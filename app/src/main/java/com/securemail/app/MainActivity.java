package com.securemail.app;

import android.Manifest;
import android.animation.ObjectAnimator;
import android.app.Activity;
import android.app.DownloadManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.PorterDuff;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.util.Base64;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.GeolocationPermissions;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebStorage;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebViewDatabase;
import android.widget.FrameLayout;
import android.widget.GridLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * Single-site browser for e.mail.ru protected by a PIN.
 * Two wrong PIN entries in a row erase all cookies (login), history, cache and web storage.
 */
public class MainActivity extends Activity {

    private static final String HOME_URL = "https://e.mail.ru/";
    private static final int MAX_WRONG_ATTEMPTS = 2;
    private static final int PIN_LENGTH = 4;
    private static final int REQ_FILE_CHOOSER = 1001;
    private static final int REQ_STORAGE = 1002;

    private static final String PREFS = "secure_lock";
    private static final String KEY_HASH = "pin_hash";
    private static final String KEY_SALT = "pin_salt";
    private static final String KEY_FAILS = "wrong_attempts";

    private SharedPreferences prefs;
    private FrameLayout root;
    private WebView webView;
    private ProgressBar progressBar;
    private LinearLayout lockView;
    private TextView subtitleText;
    private TextView errorText;
    private LinearLayout dotsRow;
    private final View[] dots = new View[PIN_LENGTH];
    private boolean inputBlocked = false;

    private final StringBuilder entered = new StringBuilder();
    private String newPinFirstEntry = null;
    private boolean siteLoaded = false;
    private boolean clearHistoryOnNextLoad = false;
    private boolean pickingFile = false;
    private ValueCallback<Uri[]> fileCallback;

    // ------------------------------------------------------------------ lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Hide content from screenshots and the recent-apps preview.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE);

        prefs = getSharedPreferences(PREFS, MODE_PRIVATE);

        loadPalette();
        root = new FrameLayout(this);

        webView = new WebView(this);
        setupWebView();
        root.addView(webView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setVisibility(View.GONE);
        FrameLayout.LayoutParams pbLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(4), Gravity.TOP);
        root.addView(progressBar, pbLp);

        lockView = buildLockView();
        root.addView(lockView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(root);
        showLock(null);
    }

    @Override
    protected void onStop() {
        super.onStop();
        // Lock every time the app leaves the screen (except while picking an attachment).
        if (!pickingFile) {
            showLock(null);
        }
        CookieManager.getInstance().flush();
    }

    @Override
    protected void onDestroy() {
        if (webView != null) {
            webView.stopLoading();
            webView.destroy();
        }
        super.onDestroy();
    }

    @Override
    public void onBackPressed() {
        if (lockView.getVisibility() == View.VISIBLE) {
            moveTaskToBack(true);
        } else if (webView.canGoBack()) {
            webView.goBack();
        } else {
            moveTaskToBack(true);
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE_CHOOSER) {
            pickingFile = false;
            if (fileCallback != null) {
                fileCallback.onReceiveValue(
                        WebChromeClient.FileChooserParams.parseResult(resultCode, data));
                fileCallback = null;
            }
        }
    }

    // ------------------------------------------------------------------ WebView

    private void setupWebView() {
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);
        s.setSupportMultipleWindows(false);          // target=_blank opens in the same view
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true);
        s.setSaveFormData(false);
        if (Build.VERSION.SDK_INT >= 33) {
            s.setAlgorithmicDarkeningAllowed(true);   // dark page when phone is in dark mode
        }

        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(webView, true);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return handleUrl(view, request.getUrl());
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                if (clearHistoryOnNextLoad && url != null && !url.startsWith("about:")) {
                    view.clearHistory();
                    clearHistoryOnNextLoad = false;
                }
                CookieManager.getInstance().flush();
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                progressBar.setProgress(newProgress);
                progressBar.setVisibility(newProgress < 100 ? View.VISIBLE : View.GONE);
            }

            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (fileCallback != null) {
                    fileCallback.onReceiveValue(null);
                }
                fileCallback = callback;
                try {
                    pickingFile = true;
                    startActivityForResult(params.createIntent(), REQ_FILE_CHOOSER);
                    return true;
                } catch (ActivityNotFoundException e) {
                    pickingFile = false;
                    fileCallback = null;
                    toast("No app found to pick files");
                    return false;
                }
            }
        });

        webView.setDownloadListener((url, userAgent, contentDisposition, mimeType, length) ->
                startDownload(url, userAgent, contentDisposition, mimeType));
    }

    private boolean handleUrl(WebView view, Uri uri) {
        String scheme = uri.getScheme();
        if ("http".equals(scheme) || "https".equals(scheme)) {
            return false; // stay inside the app
        }
        try {
            if ("intent".equals(scheme)) {
                Intent intent = Intent.parseUri(uri.toString(), Intent.URI_INTENT_SCHEME);
                String fallback = intent.getStringExtra("browser_fallback_url");
                if (fallback != null) {
                    view.loadUrl(fallback);
                    return true;
                }
                intent.addCategory(Intent.CATEGORY_BROWSABLE);
                intent.setComponent(null);
                intent.setSelector(null);
                startActivity(intent);
            } else {
                // mailto:, tel:, etc.
                startActivity(new Intent(Intent.ACTION_VIEW, uri));
            }
        } catch (Exception e) {
            toast("Cannot open this link");
        }
        return true;
    }

    private void startDownload(String url, String userAgent, String contentDisposition,
                               String mimeType) {
        if (url == null || !(url.startsWith("http://") || url.startsWith("https://"))) {
            toast("This file can't be downloaded here");
            return;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q
                && checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQ_STORAGE);
            toast("Allow storage access, then tap download again");
            return;
        }
        try {
            String fileName = URLUtil.guessFileName(url, contentDisposition, mimeType);
            DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
            req.setMimeType(mimeType);
            String cookies = CookieManager.getInstance().getCookie(url);
            if (cookies != null) {
                req.addRequestHeader("Cookie", cookies);
            }
            req.addRequestHeader("User-Agent", userAgent);
            req.setTitle(fileName);
            req.setNotificationVisibility(
                    DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName);
            DownloadManager dm = (DownloadManager) getSystemService(DOWNLOAD_SERVICE);
            dm.enqueue(req);
            toast("Downloading " + fileName);
        } catch (Exception e) {
            toast("Download failed");
        }
    }

    // ------------------------------------------------------------------ wipe

    /** Erase login, cookies, history, cache, web storage and saved form data. */
    @SuppressWarnings("deprecation")
    private void wipeAllData() {
        webView.stopLoading();

        CookieManager cm = CookieManager.getInstance();
        cm.removeAllCookies(null);
        cm.removeSessionCookies(null);
        cm.flush();

        WebStorage.getInstance().deleteAllData();
        GeolocationPermissions.getInstance().clearAll();

        WebViewDatabase db = WebViewDatabase.getInstance(this);
        db.clearHttpAuthUsernamePassword();
        db.clearFormData();
        db.clearUsernamePassword();

        webView.clearCache(true);
        webView.clearFormData();
        webView.clearHistory();
        webView.clearSslPreferences();
        webView.clearMatches();

        deleteContents(getCacheDir());
        File webViewDir = new File(getApplicationInfo().dataDir, "app_webview");
        deleteContents(new File(webViewDir, "Default/Service Worker"));
        deleteContents(new File(webViewDir, "Default/IndexedDB"));
        deleteContents(new File(webViewDir, "Default/Local Storage"));
        deleteContents(new File(webViewDir, "Default/Session Storage"));

        siteLoaded = false;
        clearHistoryOnNextLoad = true;
        webView.loadUrl("about:blank");
    }

    private static void deleteContents(File dir) {
        if (dir == null || !dir.exists()) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f.isDirectory()) deleteContents(f);
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    // ------------------------------------------------------------------ PIN logic

    private boolean hasPin() {
        return prefs.getString(KEY_HASH, null) != null;
    }

    private void showLock(String message) {
        entered.setLength(0);
        newPinFirstEntry = null;
        inputBlocked = false;
        subtitleText.setText(hasPin() ? "Enter your passcode" : "Create a passcode");
        errorText.setText(message == null ? "" : message);
        updateDots(false);
        lockView.animate().cancel();
        lockView.setAlpha(1f);
        lockView.setVisibility(View.VISIBLE);
        lockView.bringToFront();
        setBars(true);
    }

    private void unlock() {
        entered.setLength(0);
        errorText.setText("");
        inputBlocked = true;
        setBars(false);
        lockView.animate().alpha(0f).setDuration(220).withEndAction(() -> {
            lockView.setVisibility(View.GONE);
            lockView.setAlpha(1f);
            inputBlocked = false;
            updateDots(false);
        }).start();
        if (!siteLoaded) {
            siteLoaded = true;
            webView.loadUrl(HOME_URL);
        }
    }

    private void onDigit(String d) {
        if (inputBlocked || entered.length() >= PIN_LENGTH) return;
        errorText.setText("");
        entered.append(d);
        updateDots(false);
        if (entered.length() == PIN_LENGTH) {
            inputBlocked = true;
            // short pause so the last dot is visible before checking
            lockView.postDelayed(this::submit, 120);
        }
    }

    private void onDelete() {
        if (inputBlocked || entered.length() == 0) return;
        entered.setLength(entered.length() - 1);
        updateDots(false);
    }

    private void submit() {
        String pin = entered.toString();

        if (!hasPin()) {
            if (newPinFirstEntry == null) {
                newPinFirstEntry = pin;
                entered.setLength(0);
                updateDots(false);
                subtitleText.setText("Confirm your passcode");
                inputBlocked = false;
            } else if (newPinFirstEntry.equals(pin)) {
                savePin(pin);
                newPinFirstEntry = null;
                unlock();
            } else {
                newPinFirstEntry = null;
                subtitleText.setText("Create a passcode");
                rejectInput("Passcodes didn't match");
            }
            return;
        }

        if (checkPin(pin)) {
            prefs.edit().putInt(KEY_FAILS, 0).commit();
            unlock();
        } else {
            int fails = prefs.getInt(KEY_FAILS, 0) + 1;
            if (fails >= MAX_WRONG_ATTEMPTS) {
                prefs.edit().putInt(KEY_FAILS, 0).commit();
                wipeAllData();
            } else {
                prefs.edit().putInt(KEY_FAILS, fails).commit();
            }
            rejectInput("Incorrect passcode");
        }
    }

    /** Red dots + shake + vibration, then reset. */
    private void rejectInput(String message) {
        updateDots(true);
        errorText.setText(message);
        dotsRow.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS);
        ObjectAnimator shake = ObjectAnimator.ofFloat(dotsRow, "translationX",
                0, dp(18), -dp(18), dp(12), -dp(12), dp(6), -dp(6), 0);
        shake.setDuration(420);
        shake.start();
        dotsRow.postDelayed(() -> {
            entered.setLength(0);
            updateDots(false);
            inputBlocked = false;
        }, 520);
    }

    private void savePin(String pin) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        String saltB64 = Base64.encodeToString(salt, Base64.NO_WRAP);
        prefs.edit()
                .putString(KEY_SALT, saltB64)
                .putString(KEY_HASH, hash(saltB64, pin))
                .putInt(KEY_FAILS, 0)
                .commit();
    }

    private boolean checkPin(String pin) {
        String salt = prefs.getString(KEY_SALT, "");
        String stored = prefs.getString(KEY_HASH, "");
        return MessageDigest.isEqual(
                stored.getBytes(StandardCharsets.UTF_8),
                hash(salt, pin).getBytes(StandardCharsets.UTF_8));
    }

    private static String hash(String salt, String pin) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] out = md.digest((salt + ":" + pin).getBytes(StandardCharsets.UTF_8));
            for (int i = 0; i < 10000; i++) {
                out = md.digest(out);
            }
            return Base64.encodeToString(out, Base64.NO_WRAP);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private void updateDots(boolean error) {
        for (int i = 0; i < PIN_LENGTH; i++) {
            GradientDrawable d = new GradientDrawable();
            d.setShape(GradientDrawable.OVAL);
            int color = error ? cError : cDotFill;
            if (error || i < entered.length()) {
                d.setColor(color);
                d.setStroke(dp(2), color);
            } else {
                d.setColor(Color.TRANSPARENT);
                d.setStroke(dp(2), cDotEmpty);
            }
            dots[i].setBackground(d);
        }
    }

    // ------------------------------------------------------------------ lock screen UI

    private static final int COLOR_ACCENT = 0xFF2F6BFF;

    // Theme palette (filled by loadPalette() from the phone's light/dark setting)
    private boolean dark;
    private int cBgTop, cBgBottom, cText, cMuted, cError, cDotFill, cDotEmpty;
    private int cKeyFill, cRipple, cKeyStroke, cPageBar;

    private void loadPalette() {
        dark = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        if (dark) {
            cBgTop = 0xFF0B1220;  cBgBottom = 0xFF16213A;
            cText = Color.WHITE;  cMuted = 0xFF94A3B8;
            cError = 0xFFFF5A5F;  cDotFill = Color.WHITE;  cDotEmpty = 0x99FFFFFF;
            cKeyFill = 0x1AFFFFFF; cRipple = 0x40FFFFFF;  cKeyStroke = Color.TRANSPARENT;
            cPageBar = 0xFF19191A;
        } else {
            cBgTop = 0xFFFFFFFF;  cBgBottom = 0xFFEEF2F8;
            cText = 0xFF0F172A;   cMuted = 0xFF64748B;
            cError = 0xFFE5484D;  cDotFill = COLOR_ACCENT; cDotEmpty = 0x800F172A;
            cKeyFill = 0xFFFFFFFF; cRipple = 0x262F6BFF; cKeyStroke = 0x140F172A;
            cPageBar = Color.WHITE;
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        boolean wasDark = dark;
        loadPalette();
        if (wasDark != dark) {
            // Rebuild the lock screen in the new theme, keeping its state.
            boolean visible = lockView.getVisibility() == View.VISIBLE;
            CharSequence sub = subtitleText.getText();
            CharSequence err = errorText.getText();
            root.removeView(lockView);
            lockView = buildLockView();
            root.addView(lockView, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            subtitleText.setText(sub);
            errorText.setText(err);
            updateDots(false);
            lockView.setVisibility(visible ? View.VISIBLE : View.GONE);
            setBars(visible);
        }
    }

    private LinearLayout buildLockView() {
        LinearLayout v = new LinearLayout(this);
        v.setOrientation(LinearLayout.VERTICAL);
        v.setGravity(Gravity.CENTER_HORIZONTAL);
        v.setBackground(new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{cBgTop, cBgBottom}));
        v.setClickable(true);   // block touches to the page underneath
        v.setFocusable(true);
        v.setPadding(dp(24), dp(24), dp(24), dp(36));

        // ---- header (takes remaining space, content centred)
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setGravity(Gravity.CENTER);
        v.addView(header, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        FrameLayout badge = new FrameLayout(this);
        GradientDrawable badgeBg = new GradientDrawable(GradientDrawable.Orientation.TL_BR,
                new int[]{0xFF4F8BFF, COLOR_ACCENT});
        badgeBg.setShape(GradientDrawable.OVAL);
        badge.setBackground(badgeBg);
        badge.setElevation(dp(6));
        ImageView icon = new ImageView(this);
        icon.setImageResource(android.R.drawable.sym_action_email);
        icon.setColorFilter(Color.WHITE, PorterDuff.Mode.SRC_IN);
        badge.addView(icon, new FrameLayout.LayoutParams(dp(34), dp(34), Gravity.CENTER));
        header.addView(badge, new LinearLayout.LayoutParams(dp(68), dp(68)));

        TextView title = new TextView(this);
        title.setText("Mail Secure");
        title.setTextColor(cText);
        title.setTextSize(22);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        title.setGravity(Gravity.CENTER);
        title.setPadding(0, dp(18), 0, dp(4));
        header.addView(title);

        subtitleText = new TextView(this);
        subtitleText.setTextColor(cMuted);
        subtitleText.setTextSize(15);
        subtitleText.setGravity(Gravity.CENTER);
        header.addView(subtitleText);

        dotsRow = new LinearLayout(this);
        dotsRow.setOrientation(LinearLayout.HORIZONTAL);
        dotsRow.setGravity(Gravity.CENTER);
        dotsRow.setPadding(0, dp(28), 0, dp(14));
        for (int i = 0; i < PIN_LENGTH; i++) {
            View dot = new View(this);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(14), dp(14));
            lp.setMargins(dp(11), 0, dp(11), 0);
            dotsRow.addView(dot, lp);
            dots[i] = dot;
        }
        header.addView(dotsRow);

        errorText = new TextView(this);
        errorText.setTextColor(cError);
        errorText.setTextSize(13);
        errorText.setGravity(Gravity.CENTER);
        errorText.setMinHeight(dp(20));
        header.addView(errorText);

        // ---- keypad
        String[][] keys = {
                {"1", ""}, {"2", "ABC"}, {"3", "DEF"},
                {"4", "GHI"}, {"5", "JKL"}, {"6", "MNO"},
                {"7", "PQRS"}, {"8", "TUV"}, {"9", "WXYZ"},
                {null, null}, {"0", ""}, {"DEL", null}
        };
        GridLayout grid = new GridLayout(this);
        grid.setColumnCount(3);
        int size = dp(74);
        for (String[] k : keys) {
            View key;
            if (k[0] == null) {
                key = new View(this);
            } else if (k[0].equals("DEL")) {
                key = buildDeleteKey();
            } else {
                key = buildDigitKey(k[0], k[1]);
            }
            GridLayout.LayoutParams lp = new GridLayout.LayoutParams();
            lp.width = size;
            lp.height = size;
            lp.setMargins(dp(13), dp(7), dp(13), dp(7));
            grid.addView(key, lp);
        }
        v.addView(grid, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return v;
    }

    private View buildDigitKey(String digit, String letters) {
        LinearLayout key = new LinearLayout(this);
        key.setOrientation(LinearLayout.VERTICAL);
        key.setGravity(Gravity.CENTER);
        GradientDrawable fill = new GradientDrawable();
        fill.setShape(GradientDrawable.OVAL);
        fill.setColor(cKeyFill);
        fill.setStroke(dp(1), cKeyStroke);
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.OVAL);
        mask.setColor(Color.WHITE);
        key.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), fill, mask));
        key.setClickable(true);
        key.setFocusable(true);
        key.setContentDescription(digit);
        if (!dark) key.setElevation(dp(2));   // soft shadow on light keys

        TextView num = new TextView(this);
        num.setText(digit);
        num.setTextColor(cText);
        num.setTextSize(30);
        num.setTypeface(Typeface.create("sans-serif-light", Typeface.NORMAL));
        num.setGravity(Gravity.CENTER);
        num.setIncludeFontPadding(false);
        key.addView(num);

        if (!letters.isEmpty()) {
            TextView sub = new TextView(this);
            sub.setText(letters);
            sub.setTextColor(cMuted);
            sub.setTextSize(9);
            sub.setLetterSpacing(0.2f);
            sub.setGravity(Gravity.CENTER);
            sub.setIncludeFontPadding(false);
            sub.setPadding(0, dp(2), 0, 0);
            key.addView(sub);
        }

        key.setOnClickListener(x -> {
            x.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            onDigit(digit);
        });
        return key;
    }

    private View buildDeleteKey() {
        FrameLayout key = new FrameLayout(this);
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.OVAL);
        mask.setColor(Color.WHITE);
        key.setBackground(new RippleDrawable(ColorStateList.valueOf(cRipple), null, mask));
        key.setClickable(true);
        key.setFocusable(true);
        key.setContentDescription("Delete");

        ImageView img = new ImageView(this);
        img.setImageResource(android.R.drawable.ic_input_delete);
        img.setColorFilter(cText, PorterDuff.Mode.SRC_IN);
        key.addView(img, new FrameLayout.LayoutParams(dp(28), dp(28), Gravity.CENTER));

        key.setOnClickListener(x -> {
            x.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
            onDelete();
        });
        key.setOnLongClickListener(x -> {
            if (!inputBlocked) {
                entered.setLength(0);
                updateDots(false);
            }
            return true;
        });
        return key;
    }

    /** Dark status/navigation bars on the lock screen, light ones over the mail site. */
    @SuppressWarnings("deprecation")
    private void setBars(boolean locked) {
        getWindow().setStatusBarColor(locked ? cBgTop : cPageBar);
        getWindow().setNavigationBarColor(locked ? cBgBottom : cPageBar);
        View decor = getWindow().getDecorView();
        int flags = 0;
        if (!dark) {
            flags = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                flags |= View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
            }
        }
        decor.setSystemUiVisibility(flags);
    }

    // ------------------------------------------------------------------ helpers

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_SHORT).show();
    }
}

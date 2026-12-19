package xyz.npassword.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.hardware.fingerprint.FingerprintManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Environment;
import android.os.PersistableBundle;
import android.provider.MediaStore;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.concurrent.Executor;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Npassword Android 原生層（重建版，唔用 Capacitor/Gradle）。
 * WebView 以 https://localhost/ 提供 assets/www/index.html（secure context，
 * crypto.subtle 可用），注入 window.Capacitor shim，介面同舊 Capacitor 版一致。
 * 完全離線：冇 INTERNET 權限，WebView 唔載入任何外部資源。
 */
public class MainActivity extends Activity {

    private static final String KEY_ALIAS = "npassword_biometric_key";
    private static final String PREFS = "npassword_native";
    private static final int REQ_SHARE = 4711;
    private static final int REQ_FILE = 4712;

    private WebView webView;
    private ValueCallback<Uri[]> fileCallback;
    private int pendingShareId = -1;

    /* ---------------- bridge JS（注入喺頁面 script 之前） ---------------- */
    private static final String BRIDGE_JS =
        "<script>(function(){" +
        "var seq=0,cbs={};" +
        "window.__npResolve=function(id,json){var c=cbs[id];delete cbs[id];if(c){try{c.res(JSON.parse(json));}catch(e){c.res({});}}};" +
        "window.__npReject=function(id,code,msg){var c=cbs[id];delete cbs[id];if(c){var e=new Error(msg||code);e.code=code;c.rej(e);}};" +
        "function call(plugin,method,args){return new Promise(function(res,rej){var id=++seq;cbs[id]={res:res,rej:rej};" +
        "try{window.NativeBridge.call(id,plugin,method,JSON.stringify(args||{}));}catch(e){delete cbs[id];rej(e);}});}" +
        "function plugin(name,methods){var o={};methods.forEach(function(m){o[m]=function(args){return call(name,m,args);};});return o;}" +
        "window.Capacitor={isNativePlatform:function(){return true;},getPlatform:function(){return 'android';},Plugins:{" +
        "NpasswordNative:plugin('NpasswordNative',['biometricStatus','enableBiometric','unlockBiometric','confirmBiometric','deleteBiometric','getScreenshotProtection','setScreenshotProtection','saveDocument','checkDocument','copySensitive','clearClipboard','clearShareCache','openAppSettings'])," +
        "BiometricAuthNative:plugin('BiometricAuthNative',['checkBiometry'])," +
        "Filesystem:plugin('Filesystem',['writeFile','stat','copy','requestPermissions'])," +
        "Share:plugin('Share',['share'])" +
        "}};})();</script>";

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        clearShareCacheDir();
        applyScreenshotPref();

        webView = new WebView(this);
        webView.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(true);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setSupportMultipleWindows(false);
        s.setBuiltInZoomControls(false);
        s.setDisplayZoomControls(false);
        s.setTextZoom(100);
        if (Build.VERSION.SDK_INT >= 26) s.setSafeBrowsingEnabled(true);
        webView.addJavascriptInterface(new Bridge(), "NativeBridge");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                if ("https".equals(u.getScheme()) && "localhost".equals(u.getHost())) {
                    String path = u.getPath();
                    if (path == null || path.equals("/") || path.equals("/index.html")) {
                        try {
                            InputStream in = getAssets().open("www/index.html");
                            ByteArrayOutputStream bos = new ByteArrayOutputStream();
                            byte[] buf = new byte[16384];
                            int n;
                            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
                            in.close();
                            String html = new String(bos.toByteArray(), StandardCharsets.UTF_8);
                            int idx = html.indexOf("<head>");
                            if (idx >= 0) {
                                html = html.substring(0, idx + 6) + BRIDGE_JS + html.substring(idx + 6);
                            } else {
                                html = BRIDGE_JS + html;
                            }
                            return new WebResourceResponse("text/html", "utf-8",
                                    new java.io.ByteArrayInputStream(html.getBytes(StandardCharsets.UTF_8)));
                        } catch (Exception e) {
                            return new WebResourceResponse("text/plain", "utf-8",
                                    new java.io.ByteArrayInputStream(new byte[0]));
                        }
                    }
                    return new WebResourceResponse("text/plain", "utf-8",
                            new java.io.ByteArrayInputStream(new byte[0]));
                }
                // 離線 App：任何外部請求都擋
                return new WebResourceResponse("text/plain", "utf-8",
                        new java.io.ByteArrayInputStream(new byte[0]));
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req) {
                Uri u = req.getUrl();
                if ("mailto".equals(u.getScheme())) {
                    try { startActivity(new Intent(Intent.ACTION_SENDTO, u)); } catch (Exception ignored) {}
                    return true;
                }
                return !("https".equals(u.getScheme()) && "localhost".equals(u.getHost()));
            }
        });
        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> callback,
                                             FileChooserParams params) {
                if (fileCallback != null) fileCallback.onReceiveValue(null);
                fileCallback = callback;
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                try {
                    startActivityForResult(intent, REQ_FILE);
                } catch (Exception e) {
                    fileCallback = null;
                    callback.onReceiveValue(null);
                }
                return true;
            }
        });
        setContentView(webView);
        webView.loadUrl("https://localhost/");
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_FILE) {
            Uri[] result = null;
            if (resultCode == RESULT_OK && data != null && data.getData() != null) {
                result = new Uri[]{data.getData()};
            }
            if (fileCallback != null) {
                fileCallback.onReceiveValue(result);
                fileCallback = null;
            }
        } else if (requestCode == REQ_SHARE && pendingShareId >= 0) {
            int id = pendingShareId;
            pendingShareId = -1;
            if (resultCode == RESULT_OK) {
                JSONObject o = new JSONObject();
                try { o.put("activityType", "shared"); } catch (Exception ignored) {}
                resolve(id, o);
            } else {
                reject(id, "share_cancelled", "share cancel");
            }
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) webView.goBack();
        else moveTaskToBack(true);
    }

    /* ---------------- JS 回呼 ---------------- */
    private void resolve(final int id, JSONObject obj) {
        final String json = obj == null ? "{}" : obj.toString();
        runOnUiThread(new Runnable() {
            public void run() {
                if (webView != null) {
                    webView.evaluateJavascript(
                            "window.__npResolve(" + id + "," + JSONObject.quote(json) + ")", null);
                }
            }
        });
    }

    private void reject(final int id, final String code, final String msg) {
        runOnUiThread(new Runnable() {
            public void run() {
                if (webView != null) {
                    webView.evaluateJavascript("window.__npReject(" + id + "," +
                            JSONObject.quote(code) + "," + JSONObject.quote(msg == null ? code : msg) + ")", null);
                }
            }
        });
    }

    public class Bridge {
        @JavascriptInterface
        public void call(final int id, final String plugin, final String method, final String argsJson) {
            final JSONObject args;
            try {
                args = new JSONObject(argsJson == null || argsJson.isEmpty() ? "{}" : argsJson);
            } catch (Exception e) {
                reject(id, "bad_args", "bad args");
                return;
            }
            runOnUiThread(new Runnable() {
                public void run() {
                    try {
                        dispatch(id, plugin, method, args);
                    } catch (Exception e) {
                        reject(id, "native_error", String.valueOf(e));
                    }
                }
            });
        }
    }

    private void dispatch(int id, String plugin, String method, JSONObject args) throws Exception {
        String key = plugin + "." + method;
        if (key.equals("BiometricAuthNative.checkBiometry")) {
            boolean avail = biometricAvailable();
            JSONObject o = new JSONObject();
            o.put("isAvailable", avail);
            o.put("strongBiometryIsAvailable", avail);
            o.put("biometryIsAvailable", avail);
            resolve(id, o);
        } else if (key.equals("NpasswordNative.biometricStatus")) {
            JSONObject o = new JSONObject();
            o.put("isAvailable", biometricAvailable());
            o.put("hasCredential", hasCredential());
            resolve(id, o);
        } else if (key.equals("NpasswordNative.enableBiometric")) {
            enableBiometric(id, args.optString("password", ""));
        } else if (key.equals("NpasswordNative.unlockBiometric")) {
            unlockBiometric(id);
        } else if (key.equals("NpasswordNative.confirmBiometric")) {
            confirmBiometric(id, args.optString("title", "確認身分"),
                    args.optString("subtitle", "驗證指紋或面容"));
        } else if (key.equals("NpasswordNative.deleteBiometric")) {
            deleteBiometric();
            resolve(id, new JSONObject());
        } else if (key.equals("NpasswordNative.getScreenshotProtection")) {
            JSONObject o = new JSONObject();
            o.put("enabled", screenshotEnabled());
            resolve(id, o);
        } else if (key.equals("NpasswordNative.setScreenshotProtection")) {
            boolean enabled = args.optBoolean("enabled", true);
            prefs().edit().putBoolean("screenshot", enabled).apply();
            applyScreenshotPref();
            JSONObject o = new JSONObject();
            o.put("enabled", enabled);
            resolve(id, o);
        } else if (key.equals("NpasswordNative.saveDocument")) {
            saveDocument(id, args.optString("name", "password-vault.json"),
                    args.optString("data", ""), args.optBoolean("overwrite", false),
                    args.optBoolean("backup", false));
        } else if (key.equals("NpasswordNative.checkDocument")) {
            checkDocument(id, args.optString("name", ""));
        } else if (key.equals("NpasswordNative.copySensitive")) {
            copySensitive(args.optString("text", ""));
            resolve(id, new JSONObject());
        } else if (key.equals("NpasswordNative.clearClipboard")) {
            clearClipboard();
            resolve(id, new JSONObject());
        } else if (key.equals("NpasswordNative.clearShareCache")) {
            clearShareCacheDir();
            resolve(id, new JSONObject());
        } else if (key.equals("NpasswordNative.openAppSettings")) {
            Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.parse("package:" + getPackageName()));
            startActivity(intent);
            resolve(id, new JSONObject());
        } else if (key.equals("Filesystem.writeFile")) {
            fsWriteFile(id, args);
        } else if (key.equals("Filesystem.stat")) {
            fsStat(id, args);
        } else if (key.equals("Filesystem.copy")) {
            fsCopy(id, args);
        } else if (key.equals("Filesystem.requestPermissions")) {
            JSONObject o = new JSONObject();
            o.put("publicStorage", "granted");
            resolve(id, o);
        } else if (key.equals("Share.share")) {
            shareFile(id, args);
        } else {
            reject(id, "not_implemented", key);
        }
    }

    private SharedPreferences prefs() {
        return getSharedPreferences(PREFS, MODE_PRIVATE);
    }

    /* ---------------- 防截圖 ---------------- */
    private boolean screenshotEnabled() {
        return prefs().getBoolean("screenshot", true);
    }

    private void applyScreenshotPref() {
        if (screenshotEnabled()) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        } else {
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    /* ---------------- 剪貼簿 ---------------- */
    private void copySensitive(String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        ClipData clip = ClipData.newPlainText("Npassword", text);
        if (Build.VERSION.SDK_INT >= 33) {
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
        }
        cm.setPrimaryClip(clip);
    }

    private void clearClipboard() {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (Build.VERSION.SDK_INT >= 28) {
            cm.clearPrimaryClip();
        } else {
            cm.setPrimaryClip(ClipData.newPlainText("", ""));
        }
    }

    /* ---------------- 生物驗證 ---------------- */
    private boolean biometricAvailable() {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                BiometricManager bm = (BiometricManager) getSystemService(BIOMETRIC_SERVICE);
                return bm != null && bm.canAuthenticate(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS;
            }
            FingerprintManager fm = (FingerprintManager) getSystemService(FINGERPRINT_SERVICE);
            return fm != null && fm.isHardwareDetected() && fm.hasEnrolledFingerprints();
        } catch (Exception e) {
            return false;
        }
    }

    private boolean hasCredential() {
        return prefs().contains("bio_iv") && prefs().contains("bio_ct");
    }

    private Executor mainExecutor() {
        return new Executor() {
            public void execute(Runnable r) { runOnUiThread(r); }
        };
    }

    private BiometricPrompt buildPrompt(final int id, final PromptCallback cb) {
        return new BiometricPrompt.Builder(this)
                .setTitle(cb.title)
                .setSubtitle(cb.subtitle)
                .setNegativeButton("取消", mainExecutor(), new android.content.DialogInterface.OnClickListener() {
                    public void onClick(android.content.DialogInterface d, int w) {
                        reject(id, "biometric_cancelled", "cancelled");
                    }
                })
                .setConfirmationRequired(false)
                .build();
    }

    private static class PromptCallback {
        String title = "Npassword";
        String subtitle = "驗證指紋或面容";
    }

    private BiometricPrompt.AuthenticationCallback authCallback(
            final int id, final CipherAction action) {
        return new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                try {
                    Cipher cipher = result.getCryptoObject() == null ? null
                            : result.getCryptoObject().getCipher();
                    action.onSuccess(cipher);
                } catch (Exception e) {
                    reject(id, "biometric_failed", String.valueOf(e));
                }
            }

            @Override
            public void onAuthenticationError(int errorCode, CharSequence errString) {
                reject(id, "biometric_error_" + errorCode, String.valueOf(errString));
            }

            @Override
            public void onAuthenticationFailed() {
                // 單次唔吻合，系統會俾再試，唔好 reject
            }
        };
    }

    private interface CipherAction {
        void onSuccess(Cipher cipher) throws Exception;
    }

    private SecretKey getOrCreateKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(KEY_ALIAS)) {
            return (SecretKey) ks.getKey(KEY_ALIAS, null);
        }
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .build());
        return gen.generateKey();
    }

    private void enableBiometric(final int id, final String password) {
        if (password == null || password.isEmpty()) {
            reject(id, "no_password", "no password");
            return;
        }
        try {
            deleteBiometricKeyOnly();
            SecretKey key = getOrCreateKey();
            final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            PromptCallback pc = new PromptCallback();
            pc.title = "開啟生物驗證";
            pc.subtitle = "驗證指紋或面容以儲存主密碼";
            buildPrompt(id, pc).authenticate(
                    new BiometricPrompt.CryptoObject(cipher), new CancellationSignal(),
                    mainExecutor(), authCallback(id, new CipherAction() {
                        public void onSuccess(Cipher c) throws Exception {
                            byte[] iv = c.getIV();
                            byte[] ct = c.doFinal(password.getBytes(StandardCharsets.UTF_8));
                            prefs().edit()
                                    .putString("bio_iv", Base64.encodeToString(iv, Base64.NO_WRAP))
                                    .putString("bio_ct", Base64.encodeToString(ct, Base64.NO_WRAP))
                                    .apply();
                            resolve(id, new JSONObject());
                        }
                    }));
        } catch (Exception e) {
            reject(id, "biometric_failed", String.valueOf(e));
        }
    }

    private void unlockBiometric(final int id) {
        if (!hasCredential()) {
            reject(id, "no_credential", "no_credential");
            return;
        }
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            SecretKey key = (SecretKey) ks.getKey(KEY_ALIAS, null);
            if (key == null) {
                reject(id, "no_credential", "no_credential");
                return;
            }
            byte[] iv = Base64.decode(prefs().getString("bio_iv", ""), Base64.NO_WRAP);
            final byte[] ct = Base64.decode(prefs().getString("bio_ct", ""), Base64.NO_WRAP);
            final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
            PromptCallback pc = new PromptCallback();
            pc.title = "解鎖 Npassword";
            pc.subtitle = "驗證指紋或面容";
            buildPrompt(id, pc).authenticate(
                    new BiometricPrompt.CryptoObject(cipher), new CancellationSignal(),
                    mainExecutor(), authCallback(id, new CipherAction() {
                        public void onSuccess(Cipher c) throws Exception {
                            byte[] pt = c.doFinal(ct);
                            JSONObject o = new JSONObject();
                            o.put("password", new String(pt, StandardCharsets.UTF_8));
                            resolve(id, o);
                        }
                    }));
        } catch (KeyPermanentlyInvalidatedException e) {
            deleteBiometric();
            reject(id, "key_invalidated", "key_invalidated");
        } catch (Exception e) {
            String msg = String.valueOf(e);
            if (msg.contains("KeyPermanentlyInvalidated")) {
                deleteBiometric();
                reject(id, "key_invalidated", "key_invalidated");
            } else {
                reject(id, "biometric_failed", msg);
            }
        }
    }

    private void confirmBiometric(final int id, String title, String subtitle) {
        PromptCallback pc = new PromptCallback();
        pc.title = title;
        pc.subtitle = subtitle;
        buildPrompt(id, pc).authenticate(new CancellationSignal(), mainExecutor(),
                authCallback(id, new CipherAction() {
                    public void onSuccess(Cipher c) {
                        resolve(id, new JSONObject());
                    }
                }));
    }

    private void deleteBiometricKeyOnly() {
        try {
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS);
        } catch (Exception ignored) {}
    }

    private void deleteBiometric() {
        deleteBiometricKeyOnly();
        prefs().edit().remove("bio_iv").remove("bio_ct").apply();
    }

    /* ---------------- 檔案保存（MediaStore） ---------------- */
    private String mimeFor(String name) {
        if (name.endsWith(".json")) return "application/json";
        if (name.endsWith(".csv")) return "text/csv";
        return "text/plain";
    }

    private Uri collectionFor(boolean downloads) {
        if (downloads) return MediaStore.Downloads.EXTERNAL_CONTENT_URI;
        return MediaStore.Files.getContentUri("external");
    }

    /** 搵 MediaStore 入面指定相對路徑嘅同名檔案，搵到回傳 Uri，唔到回 null。 */
    private Uri findMediaFile(boolean downloads, String relPath, String name) {
        Cursor cursor = null;
        try {
            cursor = getContentResolver().query(collectionFor(downloads),
                    new String[]{MediaStore.MediaColumns._ID,
                            MediaStore.MediaColumns.DISPLAY_NAME,
                            MediaStore.MediaColumns.RELATIVE_PATH},
                    MediaStore.MediaColumns.DISPLAY_NAME + "=?",
                    new String[]{name}, null);
            if (cursor == null) return null;
            int idCol = cursor.getColumnIndexOrThrow(MediaStore.MediaColumns._ID);
            int pathCol = cursor.getColumnIndex(MediaStore.MediaColumns.RELATIVE_PATH);
            while (cursor.moveToNext()) {
                String rp = pathCol >= 0 ? cursor.getString(pathCol) : "";
                if (rp == null) rp = "";
                String norm = rp.endsWith("/") ? rp : rp + "/";
                if (norm.equals(relPath + "/") || rp.equals(relPath)) {
                    return Uri.withAppendedPath(collectionFor(downloads),
                            String.valueOf(cursor.getLong(idCol)));
                }
            }
            return null;
        } catch (Exception e) {
            return null;
        } finally {
            if (cursor != null) cursor.close();
        }
    }

    private byte[] readUriBytes(Uri uri) throws Exception {
        InputStream in = getContentResolver().openInputStream(uri);
        if (in == null) throw new Exception("open_failed");
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        int n;
        while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
        in.close();
        return bos.toByteArray();
    }

    /** 寫入指定資料夾（Documents 或 Download 下嘅 Npassword），回傳 Uri。 */
    private Uri writeMediaFile(boolean downloads, String relPath, String name, byte[] data)
            throws Exception {
        Uri existing = findMediaFile(downloads, relPath, name);
        Uri uri = existing;
        if (uri == null) {
            ContentValues values = new ContentValues();
            values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
            values.put(MediaStore.MediaColumns.MIME_TYPE, mimeFor(name));
            values.put(MediaStore.MediaColumns.RELATIVE_PATH, relPath);
            values.put(MediaStore.MediaColumns.IS_PENDING, 1);
            uri = getContentResolver().insert(collectionFor(downloads), values);
            if (uri == null) throw new Exception("insert_failed");
        }
        OutputStream out = getContentResolver().openOutputStream(uri, "wt");
        if (out == null) throw new Exception("open_output_failed");
        out.write(data);
        out.flush();
        out.close();
        ContentValues done = new ContentValues();
        done.put(MediaStore.MediaColumns.IS_PENDING, 0);
        try { getContentResolver().update(uri, done, null, null); } catch (Exception ignored) {}
        // 驗證寫入完整
        byte[] back = readUriBytes(uri);
        if (back.length != data.length) throw new Exception("verify_failed");
        return uri;
    }

    private void saveDocument(final int id, final String name, final String data,
                              final boolean overwrite, final boolean backup) {
        new Thread(new Runnable() {
            public void run() {
                byte[] bytes = data.getBytes(StandardCharsets.UTF_8);
                String docsPath = Environment.DIRECTORY_DOCUMENTS + "/Npassword";
                String dlPath = Environment.DIRECTORY_DOWNLOADS + "/Npassword";
                Exception docsError = null;
                try {
                    boolean backedUp = false;
                    Uri existing = findMediaFile(false, docsPath, name);
                    if (existing != null && overwrite && backup) {
                        byte[] old = readUriBytes(existing);
                        writeMediaFile(false, docsPath, name + ".bak", old);
                        backedUp = true;
                    }
                    Uri uri = writeMediaFile(false, docsPath, name, bytes);
                    JSONObject o = new JSONObject();
                    o.put("path", docsPath + "/" + name);
                    o.put("name", name);
                    o.put("uri", uri.toString());
                    o.put("backedUp", backedUp);
                    o.put("savedToDownloads", false);
                    resolve(id, o);
                    return;
                } catch (Exception e) {
                    docsError = e;
                }
                // Documents 失敗，退去 Download/Npassword
                try {
                    boolean backedUp = false;
                    Uri existing = findMediaFile(true, dlPath, name);
                    if (existing != null && overwrite && backup) {
                        byte[] old = readUriBytes(existing);
                        writeMediaFile(true, dlPath, name + ".bak", old);
                        backedUp = true;
                    }
                    Uri uri = writeMediaFile(true, dlPath, name, bytes);
                    JSONObject o = new JSONObject();
                    o.put("path", dlPath + "/" + name);
                    o.put("name", name);
                    o.put("uri", uri.toString());
                    o.put("backedUp", backedUp);
                    o.put("savedToDownloads", true);
                    resolve(id, o);
                } catch (Exception e2) {
                    reject(id, "save_failed:" + docsError.getClass().getSimpleName() + "@documents",
                            "save_failed");
                }
            }
        }).start();
    }

    private void checkDocument(final int id, final String name) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    String docsPath = Environment.DIRECTORY_DOCUMENTS + "/Npassword";
                    String dlPath = Environment.DIRECTORY_DOWNLOADS + "/Npassword";
                    JSONObject o = new JSONObject();
                    Uri uri = findMediaFile(false, docsPath, name);
                    if (uri != null) {
                        o.put("exists", true);
                        o.put("path", docsPath + "/" + name);
                        o.put("uri", uri.toString());
                    } else {
                        uri = findMediaFile(true, dlPath, name);
                        if (uri != null) {
                            o.put("exists", true);
                            o.put("path", dlPath + "/" + name);
                            o.put("uri", uri.toString());
                        } else {
                            o.put("exists", false);
                            o.put("path", "");
                        }
                    }
                    resolve(id, o);
                } catch (Exception e) {
                    reject(id, "check_failed", String.valueOf(e));
                }
            }
        }).start();
    }

    /* ---------------- Filesystem plugin ---------------- */
    private File baseDirFor(String directory) {
        if ("CACHE".equals(directory)) return getCacheDir();
        if ("DATA".equals(directory)) return getFilesDir();
        return null;
    }

    private void fsWriteFile(final int id, final JSONObject args) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    String path = args.optString("path", "");
                    String data = args.optString("data", "");
                    String directory = args.optString("directory", "CACHE");
                    byte[] bytes = data.getBytes(StandardCharsets.UTF_8);
                    JSONObject o = new JSONObject();
                    if ("DOCUMENTS".equals(directory)) {
                        String name = new File(path).getName();
                        String parent = new File(path).getParent();
                        String rel = Environment.DIRECTORY_DOCUMENTS +
                                (parent == null ? "" : "/" + parent);
                        Uri uri = writeMediaFile(false, rel, name, bytes);
                        o.put("uri", uri.toString());
                    } else {
                        File base = baseDirFor(directory);
                        if (base == null) base = getCacheDir();
                        File target = new File(base, path);
                        File parentDir = target.getParentFile();
                        if (parentDir != null) parentDir.mkdirs();
                        FileOutputStream fos = new FileOutputStream(target);
                        fos.write(bytes);
                        fos.close();
                        o.put("uri", ShareFileProvider.uriFor(target.getName()).toString());
                    }
                    resolve(id, o);
                } catch (Exception e) {
                    reject(id, "save_failed", String.valueOf(e));
                }
            }
        }).start();
    }

    private void fsStat(final int id, final JSONObject args) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    String path = args.optString("path", "");
                    String directory = args.optString("directory", "");
                    JSONObject o = new JSONObject();
                    if ("DOCUMENTS".equals(directory)) {
                        String name = new File(path).getName();
                        String parent = new File(path).getParent();
                        String rel = Environment.DIRECTORY_DOCUMENTS +
                                (parent == null ? "" : "/" + parent);
                        Uri uri = findMediaFile(false, rel, name);
                        if (uri == null) {
                            reject(id, "missing_file", "missing_file");
                            return;
                        }
                        o.put("uri", uri.toString());
                        o.put("type", "file");
                        o.put("size", readUriBytes(uri).length);
                    } else {
                        File base = baseDirFor(directory);
                        if (base == null) base = getCacheDir();
                        File target = new File(base, path);
                        if (!target.exists()) {
                            reject(id, "missing_file", "missing_file");
                            return;
                        }
                        o.put("uri", ShareFileProvider.uriFor(target.getName()).toString());
                        o.put("type", target.isDirectory() ? "directory" : "file");
                        o.put("size", target.length());
                    }
                    resolve(id, o);
                } catch (Exception e) {
                    reject(id, "stat_failed", String.valueOf(e));
                }
            }
        }).start();
    }

    private void fsCopy(final int id, final JSONObject args) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    String from = args.optString("from", "");
                    String to = args.optString("to", "");
                    String directory = args.optString("directory", "DOCUMENTS");
                    if ("DOCUMENTS".equals(directory)) {
                        String fromName = new File(from).getName();
                        String fromParent = new File(from).getParent();
                        String rel = Environment.DIRECTORY_DOCUMENTS +
                                (fromParent == null ? "" : "/" + fromParent);
                        Uri uri = findMediaFile(false, rel, fromName);
                        if (uri == null) {
                            reject(id, "missing_file", "missing_file");
                            return;
                        }
                        byte[] data = readUriBytes(uri);
                        writeMediaFile(false, rel, new File(to).getName(), data);
                    } else {
                        File base = baseDirFor(directory);
                        if (base == null) base = getCacheDir();
                        File src = new File(base, from);
                        File dst = new File(base, to);
                        if (dst.getParentFile() != null) dst.getParentFile().mkdirs();
                        java.nio.file.Files.copy(src.toPath(), dst.toPath(),
                                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    }
                    resolve(id, new JSONObject());
                } catch (Exception e) {
                    reject(id, "copy_failed", String.valueOf(e));
                }
            }
        }).start();
    }

    /* ---------------- Share ---------------- */
    private void shareFile(int id, JSONObject args) {
        try {
            JSONArray files = args.optJSONArray("files");
            String title = args.optString("dialogTitle", args.optString("title", "分享"));
            Intent intent = new Intent(Intent.ACTION_SEND);
            if (files != null && files.length() > 0) {
                Uri uri = Uri.parse(files.optString(0));
                intent.setType(mimeFor(uri.getLastPathSegment() == null ? "" : uri.getLastPathSegment()));
                intent.putExtra(Intent.EXTRA_STREAM, uri);
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } else {
                intent.setType("text/plain");
                intent.putExtra(Intent.EXTRA_TEXT, args.optString("text", ""));
            }
            if (args.has("title")) intent.putExtra(Intent.EXTRA_SUBJECT, args.optString("title"));
            pendingShareId = id;
            startActivityForResult(Intent.createChooser(intent, title), REQ_SHARE);
        } catch (Exception e) {
            pendingShareId = -1;
            reject(id, "share_failed", String.valueOf(e));
        }
    }

    private void clearShareCacheDir() {
        try {
            File dir = new File(getCacheDir(), "share");
            deleteRecursive(dir);
        } catch (Exception ignored) {}
    }

    private void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File c : children) deleteRecursive(c);
            }
        }
        f.delete();
    }
}

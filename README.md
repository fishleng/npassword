# Npassword

主密碼密碼管理器，完全離線、本機處理、冇網絡權限。
保管你的所有密碼並加密保護，本機處理離線操作。

- 網頁版：https://66808146.xyz
- 私隱政策：https://939499.xyz/privacy
- 聯絡：info@939499.xyz
- 開發者：939499

## 加密

- AES-256-GCM，隨機 salt 同 IV
- PBKDF2-HMAC-SHA-256，600,000 次
- 主密碼唔會儲存，冇後門；主密碼同安全碼都唔見就開唔返

## 結構

- `www/index.html`：成個介面同加密邏輯，單一檔案，網頁版同 Android 版共用
- Android 版用 Capacitor 封裝，加指紋解鎖、檔案存取、系統分享
- package：`xyz.npassword.app`

## 授權

GPL-3.0。改版都要開源。

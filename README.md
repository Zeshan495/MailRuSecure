# Mail Secure – PIN-locked e.mail.ru app

## Get the APK (free, no PC setup needed)
1. Create a free account at github.com and make a new repository (e.g. `mail-secure`). Private is fine.
2. Upload ALL files from this folder (keep the folder structure, including the hidden `.github` folder).
   Easiest: on the repo page click "uploading an existing file" and drag the whole unzipped folder in.
3. Open the **Actions** tab. The "Build APK" job starts automatically (or click "Run workflow").
4. When it shows a green tick (~3–5 min), open the run and download **MailSecure-APK** at the bottom.
5. Unzip it → `MailSecure.apk`. Copy to your phone and install (allow "Install unknown apps").

## Or build with Android Studio
Open this folder in Android Studio → Build → Build APK(s).

## Behaviour
- First launch: create a 4-digit passcode (enter twice).
- Every time the app is opened or comes back from background, the PIN is required.
- 2 wrong passcodes in a row silently erase all cookies (login), history, cache and site storage.
- Screenshots and recent-apps preview are blocked.

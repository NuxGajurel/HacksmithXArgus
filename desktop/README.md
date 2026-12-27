# HACKSMITH desktop

An Electron app for Windows. It starts its own copy of the Python engine, so scans and fixes run on the user's computer.

```
npm install
py -m pip install pyinstaller
powershell -ExecutionPolicy Bypass -File engine.ps1   # pack the Python engine
npm test
npm start                                              # run from source
npm run dist                                           # installer in release/
```

Build outside OneDrive if you can: the output is about 350 MB.

`config.json` holds only public values: the Clerk publishable key, the website address and the public licence key. Leave them empty and the app runs as the free version without accounts.

- The page is served from `argus-app://app`. The main process passes its calls to the engine on a random local port, with a key made fresh at every start.
- Pro is checked in the main process against a licence signed by the website. It works offline for 7 days. As with any app that runs on someone's own computer, a determined person can patch it.
- The installer isn't signed yet, so Windows SmartScreen warns about it. Buy a code-signing certificate before giving it to customers.

## Updates

Installed copies look at `updateUrl` in `config.json` when they start, every 6 hours, and when the person comes back to the window. If a newer version is announced, they show it with an Update now button. Nothing installs until the person presses it.

To release a new version:

1. Raise `version` in `package.json` and build the installer.
2. Run `node release.mjs path/to/HACKSMITH-Setup.exe "What changed"`. It signs the version, size and SHA-256, and writes `web/public/update.json`. The app downloads it from the website's `/download`, which forwards to the website's `DOWNLOAD_URL`.
3. Upload the installer, then build and deploy the website.

- The signing key is in `.env.local`. Back it up and keep it private. Without it, installed copies can't be updated; anyone who has it can publish updates.
- Before sharing HACKSMITH with other people, set `updateUrl` to the real website (`https://.../update.json`) and rebuild. It points to `localhost` until then, so only this computer gets updates.

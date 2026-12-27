# HACKSMITH website

A Next.js site for Vercel: the homepage, sign-in, plans and signed licences. It never scans, and it never receives cases or evidence. It keeps no state, so Vercel can run as many copies as it needs.

| Path | Use |
|---|---|
| `/` | Homepage: features, how it works, pricing and the download |
| `/demo` | The real HACKSMITH interface. Visitors get a recorded run of the made-up demo case, because a website can't look inside their computer |
| `/upgrade` | Clerk's sign-in, plan and checkout |
| `POST /v1/license` | Checks a Clerk session and returns a signed licence, valid 7 days |
| `/healthz` | `{"ok":true,"accounts":true}` once every setting is in place |

## Keep it the same as the app

`public/argus*`, `public/stage.js`, `public/vendor` and `public/demo.json` are copies made from the app. After changing `dashboard.html`, `stage.js` or the investigation rules, run `npm run sync` and commit the result. `npm test` fails if you forget.

## The Chrome extension

`public/hacksmith-chrome.zip` is the packaged HACKSMITH extension. To offer a newer one, replace that file with the `store/HACKSMITH.zip` made by `npm run package` in the extension's project.

The **Add to Chrome** button is in `app/chrome.jsx`. Once the extension is in the Chrome Web Store, set `NEXT_PUBLIC_CHROME_STORE_URL` to its store page and build again: the button then opens the store and the manual steps disappear.

## Use it on this computer for real

Start HACKSMITH (`py argus.py`), set `ARGUS_ENGINE` in `.env.local` to its address, such as `http://127.0.0.1:8766`, then run `npm run build` and `npm run local`. The site then checks and fixes this computer, just like the app. It only answers a browser on this same computer. Never set `ARGUS_ENGINE` on Vercel; it is ignored there.

## Connect Clerk

1. Create an application at https://dashboard.clerk.com.
2. In **Native applications**, turn on the Native API.
3. In **Billing**, create a user plan whose slug is `pro`. Clerk takes payments through Stripe and doesn't support every country, so check yours.
4. Run `npm install` and `npm run keys`, then put both Clerk keys in `.env.local`.
5. Run `npm run connect`. It adds `argus-app://app/` to Clerk's redirect list, **replaces** Clerk's allowed origins with `argus-app://app`, and fills in `../desktop/config.json`.
6. Run `npm run dev` and open http://localhost:3000.

## Put it on Vercel

**From GitHub:** import the repository, set **Root Directory** to `web`, and add the settings below before the first deployment.

**From this folder:** `npm i -g vercel`, `vercel login`, `vercel link`, then:

    vercel env add NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY --environment production --no-sensitive
    vercel env add CLERK_SECRET_KEY --environment production --sensitive
    vercel env add LICENSE_PRIVATE_KEY --environment production --sensitive
    vercel env add DOWNLOAD_URL --environment production --no-sensitive
    vercel deploy --prod

Copy the values from `.env.local`; that file is never uploaded. After changing a setting, deploy again.

Then open `/healthz`, set `cloudUrl` in `../desktop/config.json` to the site's address, and build the desktop app again.

- Clerk's `pk_test_` keys are for development. Real customers need a production Clerk instance, which needs your own domain.
- Vercel's free Hobby plan is for personal or non-commercial use only. Move to Pro before charging customers.
- Put the installer on GitHub Releases as `HACKSMITH-Setup.exe` and set `DOWNLOAD_URL` to `https://github.com/YOU/REPO/releases/latest/download/HACKSMITH-Setup.exe`. That link always gives the newest version. It is over Vercel's 100 MB upload limit on Hobby.

## Add a Pro feature

1. Add its name to `pro` in `lib/plans.mjs` and deploy.
2. Check it with `has("the-name")` in `../desktop/src/main.js`, or in `PRO_KINDS` in `../desktop/src/license.js` for a scan type.
3. Show it in `OFFER` in `../dashboard.html` and `PRO` in `app/page.jsx`, then build the desktop app again.

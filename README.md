# Kaveat

Kaveat checks whether a message (SMS, WhatsApp or email) looks like a scam. It marks the words that gave it away and says what to do next. It is a progressive web app (PWA): plain HTML, CSS and JavaScript, plus one Node.js serverless function on Vercel.

## Files

| File | What it does |
|---|---|
| `index.html` | The three screens: home, checking and result |
| `styles.css` | The look: navy, white and highlighter yellow |
| `app.js` | Screen logic, word highlighting and the FTC video slideshow |
| `rules.js` | Red-flag rules and privacy masking (runs in the browser and on the server) |
| `api/check.js` | Server check: masks personal details, then asks the AI model through Vercel AI Gateway |
| `manifest.webmanifest`, `sw.js`, `icons/` | Install as an app, share messages straight into Kaveat, and work offline |
| `vercel.json` | Serves the FTC videos from the app's own address (`/media/...`) and sets security headers |

## Put it online with Vercel

1. Create a new GitHub repository called `kaveat` and upload every file in this folder, keeping the `api` and `icons` folders.
2. On vercel.com, choose **Add New → Project**, import the `kaveat` repository and press **Deploy**. Leave every setting on its default; there is no build step.
3. Open the link Vercel gives you and try the **Bank alert** example.

## The AI check

`api/check.js` calls Vercel AI Gateway (`google/gemini-3-flash`, with `google/gemini-3.1-flash-lite` as backup). On Vercel it signs in automatically with the project's OIDC token, so you don't need an API key. If the AI can't be reached, Kaveat still answers using the red-flag rules and says that it did.

Before anything goes to the AI, names, phone numbers, account numbers, card numbers, emails and codes are replaced with tags like `[PHONE]`.

## The videos

The slideshow plays four scam-awareness videos from the U.S. Federal Trade Commission (FTC). They are public-domain U.S. government works that the FTC asks people to share. They load only when the slideshow is on screen, play muted, and don't play on their own when Data Saver is on.

## Try it on your computer

Any static file server works for the screens, for example `npx serve .`. The AI check and the videos need Vercel, so on your computer the app falls back to the rules check and shows a "Watch it on FTC.gov" link instead of each video.

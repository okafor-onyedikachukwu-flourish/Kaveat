import { analyze, mask, SCAM_TYPES, RULES_ADVICE } from "../rules.js";

const MODELS = ["google/gemini-3-flash", "google/gemini-3.1-flash-lite"];
const GATEWAY = "https://ai-gateway.vercel.sh/v1/chat/completions";

const SYSTEM = `You are Kaveat, a careful assistant that helps ordinary people decide whether a message they received (SMS, WhatsApp, email) is a scam.
Personal details in the message were replaced with tags like [PHONE], [ACCOUNT], [NAME], [EMAIL], [CARD], [CODE]. Treat the tags as normal details.
You also get red flags found by simple rules. They can be wrong or incomplete: judge the whole message yourself.

Reply with JSON only, no other text:
{"risk":"high|medium|low|unsure","scam_type":"fake_bank_otp|prize_grant|job_loan|exam|other_scam|not_scam|unclear","summary":"...","red_flags":[{"reason":"...","quote":"..."}],"safe_signs":[{"reason":"...","quote":"..."}],"advice":["..."]}

How to judge:
- high: clear signs of fraud, e.g. asks for OTP, PIN, BVN, password or card details; asks for a fee before paying out a prize, job or loan; a prize or grant the person did not enter; exam score upgrades or leaked answers; a suspicious or shortened link with pressure or threats.
- medium: some warning signs, but it could be genuine.
- low: reads like a normal message and asks for no money, codes, downloads or clicks.
- unsure: too short or too unclear to judge.
- Genuine bank debit or credit alerts, and OTP messages that say "do not share", are usually legitimate.
- Banks never ask for PIN, OTP or BVN by message. Exam boards (JAMB, WAEC, NECO) never upgrade scores.
- Never claim certainty.

summary: one or two short sentences, under 22 words in total, saying what kind of message this is and the main reason for your verdict. Example: "A fake bank alert. It asks for your BVN and rushes you with a deadline."
red_flags: up to 5 warning signs, most important first. reason: plain, simple English, under 14 words, specific to this message. quote: the exact words from the message that show this sign, copied character for character, at most 8 words; use "" if no single phrase shows it. Empty list if there are none.
safe_signs: only when risk is low, up to 3 signs the message looks genuine, in the same reason/quote form. Otherwise an empty list.
advice: 2 or 3 short practical next steps. Never tell the person to tap the link or reply to the sender. Point them to the organisation's official contact details that they find themselves.`;

async function askModel(masked, flags, token) {
  const user = `Message:\n"""\n${masked.slice(0, 4000)}\n"""\nRule red flags: ${flags.length ? flags.map((f) => f.text).join(" | ") : "none"}`;
  let lastErr;
  for (const model of MODELS) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 14000);
      const r = await fetch(GATEWAY, {
        method: "POST",
        signal: ctrl.signal,
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          model,
          temperature: 0.2,
          max_tokens: 900,
          response_format: { type: "json_object" },
          messages: [{ role: "system", content: SYSTEM }, { role: "user", content: user }],
        }),
      });
      clearTimeout(timer);
      if (!r.ok) throw new Error(`gateway ${r.status}: ${(await r.text()).slice(0, 300)}`);
      const data = await r.json();
      const raw = data?.choices?.[0]?.message?.content || "";
      const json = JSON.parse(raw.replace(/^```(?:json)?\s*|\s*```$/g, "").trim());
      return { ...json, model };
    } catch (e) {
      lastErr = e;
      console.error("model failed", model, String(e).slice(0, 300));
    }
  }
  throw lastErr;
}

const RISKS = new Set(["high", "medium", "low", "unsure"]);

// Accept [{reason, quote}] or plain strings; return [{text, quote}] or null if unusable.
function cleanSigns(list, max) {
  if (!Array.isArray(list)) return null;
  return list
    .map((x) => (typeof x === "string" ? { text: x, quote: "" } : { text: String(x?.reason || x?.text || ""), quote: String(x?.quote || "") }))
    .filter((x) => x.text)
    .slice(0, max)
    .map((x) => ({ text: x.text.slice(0, 160), quote: x.quote.slice(0, 120) }));
}

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  let text = "";
  if (req.method === "POST") {
    const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : req.body || {};
    text = String(body.text || "");
  } else if (req.method === "GET") {
    text = String(req.query?.text || "");
  } else {
    return res.status(405).json({ error: "Use POST" });
  }
  text = text.trim().slice(0, 5000);
  if (!text) return res.status(400).json({ error: "No message to check" });

  const rules = analyze(text);
  const masked = mask(text);
  const ruleFlags = rules.flags.map((f) => ({ text: f.text, quote: f.quote }));
  const base = {
    masked,
    risk: rules.risk,
    scam_type: rules.scam_type,
    scam_label: SCAM_TYPES[rules.scam_type],
    summary: null,
    red_flags: ruleFlags,
    safe_signs: rules.safe,
    advice: RULES_ADVICE[rules.risk],
    source: "rules",
  };

  const token = req.headers["x-vercel-oidc-token"] || process.env.VERCEL_OIDC_TOKEN || process.env.AI_GATEWAY_API_KEY;
  if (!token) return res.status(200).json({ ...base, note: "AI check unavailable" });

  try {
    const ai = await askModel(masked, rules.flags, token);
    let risk = RISKS.has(ai.risk) ? ai.risk : rules.risk;
    // safety net: strong rule evidence never ends up as "low"
    if (risk === "low" && rules.score >= 6) risk = "medium";
    const scam_type = SCAM_TYPES[ai.scam_type] ? ai.scam_type : rules.scam_type;
    const red_flags = cleanSigns(ai.red_flags, 5) ?? ruleFlags;
    const safe_signs = risk === "low" ? cleanSigns(ai.safe_signs, 3) ?? rules.safe : [];
    const advice = Array.isArray(ai.advice) && ai.advice.length ? ai.advice.filter((x) => typeof x === "string").slice(0, 3) : RULES_ADVICE[risk];
    return res.status(200).json({
      ...base,
      risk,
      scam_type,
      scam_label: SCAM_TYPES[scam_type],
      summary: typeof ai.summary === "string" ? ai.summary.slice(0, 200) : null,
      red_flags,
      safe_signs,
      advice,
      source: "ai",
      model: ai.model,
    });
  } catch (e) {
    return res.status(200).json({ ...base, note: "AI check unavailable" });
  }
}

// Kaveat red-flag rules and privacy masking.
// Shared by the browser (instant / offline check) and the server (before the AI check).

const RULES = [
  {
    id: "secret", w: 4,
    re: /\b(otp|one[- ]?time (?:pass(?:word|code)?|code)|pin|bvn|nin|cvv|password|passcode|token|security (?:question|code)|login details)\b/i,
    need: /\b(send|share|provide|verify|confirm|enter|update|reply|click|tell|give|validate|link|re-?activate|submit)\b/i,
    unless: /\b(do not|don't|dont|never|will never|we will not)\s+(share|disclose|give|tell|ask)/i,
    text: "Asks for a secret code or ID (like OTP, PIN or BVN). Banks never ask for these by message.",
  },
  {
    id: "shortlink", w: 3,
    re: /\b(bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|shorturl\.at|tiny\.cc|ow\.ly|rebrand\.ly|s\.id|t\.ly|bit\.do)\/\S+/i,
    text: "Uses a shortened link that hides where it really goes.",
  },
  {
    id: "link", w: 1,
    re: /\b(?:https?:\/\/|www\.)\S+|\b[a-z0-9-]+\.(?:com|ng|com\.ng|net|org|xyz|top|info|site|online|live|link|click|app|vip|shop)\b(?:\/\S*)?/i,
    text: "Contains a link. Check where it really goes before you tap it.",
  },
  {
    id: "apk", w: 4,
    re: /\.apk\b|\b(download|install)\b.{0,30}\b(app|apk|application)\b/i,
    text: "Asks you to download or install an app from a message.",
  },
  {
    id: "fee", w: 3,
    re: /\b(pay|send|transfer|deposit|remit)\b.{0,50}\b(fee|charge|registration|processing|activation|clearance|delivery|handling|commitment|form)\b|\b(processing|registration|activation|clearance|commitment|handling|delivery) fee\b/i,
    text: "Asks you to pay a fee first. Real prizes, jobs and loans don't charge you to release money.",
  },
  {
    id: "urgent", w: 2,
    re: /\b(urgent(?:ly)?|immediately|right away|asap|act now|final (?:warning|notice)|last chance|today only|expires? (?:today|soon|in)|within \d+\s?(?:min(?:ute)?s?|hours?|hrs?)|24\s?hours?|suspend(?:ed|sion)?|restrict(?:ed|ion)?|block(?:ed)?|deactivat\w*|frozen|freeze|terminated?)\b/i,
    unless: /\b(do not|don't|dont|never)\s+(share|disclose|give)\b/i,
    text: "Creates pressure with a deadline or a threat to your account.",
  },
  {
    id: "prize", w: 3,
    re: /\b(you (?:have )?won|winner|congratulations?|congrats|lucky (?:draw|winner|number)|claim your|you(?:'ve| have) been selected|selected (?:for|to receive)|giveaway|free (?:data|airtime|money|gift|cash)|cash prize|grant)\b/i,
    text: "Offers an unexpected prize, grant or giveaway.",
  },
  {
    id: "job", w: 3,
    re: /\b(?:earn|make)\s+(?:₦|n|\$|ngn)?\s?[\d,.]+k?\b.{0,30}\b(?:daily|per day|a day|weekly|per week|per hour|an hour)\b|\bwork(?:ing)? from home\b|\bpart[- ]time (?:job|work)\b|\bno experience (?:needed|required)\b|\btasks?\b.{0,25}\b(?:earn|paid|commission)\b|\b(?:like|subscribe|review)s?\b.{0,25}\b(?:earn|get paid)\b/i,
    text: "A job offer that pays a lot for very simple tasks.",
  },
  {
    id: "loan", w: 3,
    re: /\bloans?\b.{0,60}\b(?:approved|instant|no collateral|without collateral|guaranteed|processing fee|pre-?approved)\b/i,
    text: "A loan that is 'already approved' or needs money from you first.",
  },
  {
    id: "exam", w: 6,
    re: /\b(?:jamb|waec|neco|utme|ssce|gce|post[- ]?utme)\b.{0,80}\b(?:upgrade|increase|boost|change|expo|leak(?:ed)?|answers?|runz|runs|guaranteed)\b|\b(?:score|result) upgrade\b|\b(?:upgrade|increase|boost) (?:your )?(?:score|result|grade)s?\b/i,
    text: "Offers to upgrade exam scores or sell answers. Exam boards never do this.",
  },
  {
    id: "chatapp", w: 1,
    re: /\b(?:whatsapp|telegram|t\.me|wa\.me)\b/i,
    text: "Moves the conversation to WhatsApp or Telegram.",
  },
  {
    id: "impersonate", w: 2,
    re: /\b(?:cbn|central bank|efcc|customer care|customer service|support team|security team|account officer|admin team)\b/i,
    text: "Claims to be from a bank, agency or support team. Check this through official contacts.",
  },
  {
    id: "money", w: 2,
    re: /\b(?:send|transfer|pay)\b.{0,40}(?:\[ACCOUNT\]|\b\d{10}\b|account (?:number|no))/i,
    text: "Asks you to send money to an account.",
  },
];

export function analyze(text) {
  const t = String(text || "");
  const flags = [];
  for (const r of RULES) {
    const m = r.re.exec(t);
    if (!m) continue;
    if (r.need && !r.need.test(t)) continue;
    if (r.unless && r.unless.test(t)) continue;
    if (r.id === "link" && flags.some((f) => f.id === "shortlink")) continue;
    flags.push({ id: r.id, w: r.w, text: r.text, quote: m[0].trim().slice(0, 120) });
  }
  const score = flags.reduce((s, f) => s + f.w, 0);
  let risk = "low";
  if (score >= 6) risk = "high";
  else if (score >= 3) risk = "medium";
  if (t.trim().split(/\s+/).length < 4 && score === 0) risk = "unsure";
  const scam_type = risk === "low" ? "not_scam" : risk === "unsure" ? "unclear" : guessType(flags);
  return { flags, score, risk, scam_type, safe: risk === "low" ? safeSigns(t, flags) : [] };
}

// Signs that a message looks genuine, shown only when nothing risky was found.
function safeSigns(t, flags) {
  const out = [];
  const m = /\b(?:do not|don't|dont|never)\s+(?:share|disclose|give)\b[^.\n]{0,50}/i.exec(t);
  if (m) out.push({ text: "It warns you not to share your code. Scammers ask for the opposite.", quote: m[0].trim() });
  if (!flags.length) out.push({ text: "It doesn't ask for money, a code, a download or a tap on a link.", quote: null });
  return out;
}

function guessType(flags) {
  const ids = new Set(flags.map((f) => f.id));
  if (ids.has("exam")) return "exam";
  if (ids.has("job") || ids.has("loan")) return "job_loan";
  if (ids.has("prize")) return "prize_grant";
  if (ids.has("secret") || ids.has("impersonate")) return "fake_bank_otp";
  if (flags.length >= 2) return "other_scam";
  return flags.length ? "unclear" : "not_scam";
}

const NAME_STOP = new Set(["customer", "sir", "madam", "user", "friend", "valued", "all", "esteemed", "dear",
  "applicant", "candidate", "winner", "there", "team", "everyone", "beneficiary", "client", "member", "subscriber"]);

// Hide personal details before any text leaves the server for the AI model.
export function mask(text) {
  let t = String(text || "");
  t = t.replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, "[EMAIL]");
  t = t.replace(/\b(otp|code|pin|token|password)\b([^\d\n]{0,15})(\d{4,8})\b/gi, (m, k, mid) => `${k}${mid}[CODE]`);
  t = t.replace(/\b(?:\d[ -]?){15,18}\d\b/g, "[CARD]");
  t = t.replace(/(?:\+?234[\s-]?|\b0)[789][01]\d[\s-]?\d{3}[\s-]?\d{4}\b/g, "[PHONE]");
  t = t.replace(/\+\d[\d\s-]{7,14}\d\b/g, "[PHONE]");
  t = t.replace(/\b\d{10}\b/g, "[ACCOUNT]");
  t = t.replace(/\b\d{11,}\b/g, "[NUMBER]");
  t = t.replace(/\b(Dear|Hi|Hello|Hey|Good (?:morning|afternoon|evening))(,?\s+)((?:Mr|Mrs|Miss|Ms|Dr)\.?\s+)?([A-Z][a-z]{1,20})\b/g,
    (m, g, sp, title, name) => (NAME_STOP.has(name.toLowerCase()) ? m : `${g}${sp}${title || ""}[NAME]`));
  return t;
}

export const SCAM_TYPES = {
  fake_bank_otp: "Fake bank or OTP alert",
  prize_grant: "Fake prize or grant",
  job_loan: "Fake job or loan",
  exam: "Exam scam",
  other_scam: "Possible scam",
  not_scam: "No common scam pattern",
  unclear: "Unclear",
};

export const RULES_ADVICE = {
  high: ["Don't tap any link or reply to the sender.", "Never share your OTP, PIN, BVN or password.", "If it mentions your bank or an agency, contact them using a number you find yourself, like the one on your card."],
  medium: ["Pause before you act. Don't send money or codes yet.", "Check the claim through an official website or phone number you find yourself."],
  low: ["No common scam signs found, but that doesn't prove it's safe.", "If it involves money, confirm with the sender through a contact you already trust."],
  unsure: ["There isn't enough here to judge. Paste the full message if you can."],
};

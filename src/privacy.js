// The privacy page of Receipt Valet, served by the relay Worker at https://receiptvalet.email/privacy.
//
// The wording was approved by the operator (K Dean Olsen MD) on Nov 22, 2026; the paragraph about
// the email to the operator was added on Dec 27, 2026 with the alerts in worker.js. Every statement here
// is about what worker.js and the app do: when either changes, change this page and its date too.
// What it says about Anthropic was read on Anthropic's own pages on Nov 22, 2026 (API inputs and
// outputs deleted within 30 days except to enforce its usage policy or comply with the law; not
// used for training by default).

export const PRIVACY_EFFECTIVE = "December 27, 2026";
export const OPERATOR = "K Dean Olsen MD";
export const CONTACT = "kdeanolsen@icloud.com";

function escapeHTML(text) {
  return String(text).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
}

/**
 * The page as HTML.
 * @param {string} [sourceURL] where the service's code is published (an https address); the
 *   sentence about it is left out when there is none.
 */
export function privacyPage(sourceURL) {
  const published = /^https:\/\/[^\s"<>]+$/.test(String(sourceURL ?? ""))
    ? `<p>The code that runs the service is published, so that these statements can be checked: <a href="${escapeHTML(sourceURL)}">${escapeHTML(sourceURL)}</a>.</p>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Receipt Valet: privacy</title>
<style>
  body { font: 17px/1.5 -apple-system, system-ui, "Segoe UI", sans-serif; color: #1c1c1e; background: #fff; max-width: 42rem; margin: 0 auto; padding: 1.5rem 1.25rem 3rem; }
  h1 { font-size: 1.7rem; color: #4B2C9B; margin-bottom: 0.2rem; }
  h2 { font-size: 1.1rem; margin-top: 1.8rem; }
  .date { color: #5b5b60; margin-top: 0; }
  a { color: #4B2C9B; }
  @media (prefers-color-scheme: dark) { body { color: #f2f2f7; background: #1c1c1e; } h1, a { color: #BBA8F5; } .date { color: #aeaeb2; } }
</style>
</head>
<body>
<h1>Receipt Valet: privacy</h1>
<p class="date">Effective ${PRIVACY_EFFECTIVE}</p>

<p>Receipt Valet is an iPhone app that fills in an expense report from your receipts. It is operated by ${OPERATOR}, who also runs the receipts service at receiptvalet.email.</p>

<h2>What stays on your phone</h2>
<p>Your receipts, reports, profile details and signature are stored only on your phone. They are included in your iPhone's own backup and are deleted when you delete the app. The app has no accounts, no advertising, no analytics and no tracking.</p>

<h2>Your receipts address (optional)</h2>
<p>If you set up a receipts address, the service stores: the address itself, which includes the name you typed; a public encryption key from your phone; a scrambled form of the access token your phone uses; and the date the address was created.</p>
<p>Email you forward to the address is encrypted on arrival with your phone's key. Only your phone can read it. It is deleted when your phone collects it, or after 7 days. The service keeps no logs of messages.</p>
<p>&ldquo;Remove this address&rdquo; in the app deletes the address, its key and any waiting email.</p>
${published}

<h2>Reading receipts with Claude (optional, only with your permission)</h2>
<p>If you allow it, the app sends each receipt to Claude, an AI service run by Anthropic, to read the date, amount and category. What is sent: a picture of the receipt and, for PDF and email receipts, their text. A receipt can show your name, an address and the last digits of a card.</p>
<p>The receipt travels through the receipts service, which passes it on and does not store it. Anthropic states that it deletes API inputs and outputs within 30 days, unless it must keep them longer to enforce its usage policy or to comply with the law, and that it does not use them to train its models.</p>
<p>The service counts how many receipts each address has had read in the current month and the total cost of all reads. The per-address counts are deleted after the month ends.</p>
<p>When one address has had most or all of its reads for the month, or the month's total cost nears its limit, the service sends the operator an email with that address, its count and the month's totals. The email contains nothing from a receipt. It stays in the operator's mailbox.</p>
<p>You can switch Claude off at any time in Profile. Receipts are then read on your phone only.</p>

<h2>Pictures in emailed receipts</h2>
<p>When the app turns an emailed receipt into a PDF, it loads the pictures in that email from the sender's servers, as a mail app does when it shows an email.</p>

<h2>Who else is involved</h2>
<p>Cloudflare hosts the receipts service. Anthropic provides Claude. Apple distributes the app. Nothing is sold or shared with anyone else.</p>

<h2>Children</h2>
<p>The app is for employees submitting expense reports and is not directed at children.</p>

<h2>Questions</h2>
<p><a href="mailto:${CONTACT}">${CONTACT}</a></p>

<h2>Changes</h2>
<p>Changes to this page will be posted here with a new effective date.</p>
</body>
</html>
`;
}

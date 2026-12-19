# paste-guard

![tests](https://github.com/rcortez056-spec/paste-guard/actions/workflows/tests.yml/badge.svg)

Check text for secrets and personal data before you paste it into a chat, a ticket, a pull request or an AI prompt.

You paste into the page. Anything that looks like an API key, a password, a card number or an email lights up as you type, and a redacted copy sits next to it, ready to copy. Nothing is sent anywhere.

## The problem

The leak is rarely a hack. It is a person pasting a stack trace into a support thread, and the stack trace has a database URL in it with the password included. Or a `.env` snippet into a prompt "just to ask a quick question". Once it is in a chat log, a ticket history or a model provider's logs, you cannot take it back. The only real fix then is rotating the key.

paste-guard is the thirty seconds before the paste.

## Use it

**The page.** Live: https://paste-guard-navy.vercel.app/ or open `examples/index.html` in a browser. No build step, no install. Click "Load sample" to see every kind of finding on made-up data.

**The library.** One file, no dependencies, runs in a browser or in Node 18+.

```js
const { scan, redact } = require('./examples/paste-guard.js');

const text = 'DB_PASSWORD=hunter2hunter2 and mail jane@example.com';
const findings = scan(text);

console.log(findings.map((f) => `${f.label} on line ${f.line}`));
// [ 'Secret in an assignment on line 1', 'Email address on line 1' ]

console.log(redact(text, findings));
// DB_PASSWORD=[REDACTED:secret-assignment] and mail [REDACTED:email]
```

Each finding is `{ id, label, severity, start, end, match, line }`. `start` and `end` are string offsets, so `text.slice(start, end) === match`.

Other helpers: `segments(text, findings)` splits text into plain and flagged pieces (the page uses it for highlighting), `mask(value)` gives a short form that is safe to show on screen, `summarize(findings)` counts by severity and type, and `scan(text, { ignore: ['email'] })` skips detectors you do not want.

## What it looks for

| Severity | Detects |
| --- | --- |
| High | Private key blocks, AWS access key IDs, GitHub tokens, Anthropic and OpenAI-style API keys, Stripe live keys, Slack tokens, Google API keys, bearer tokens, passwords inside URLs, US Social Security numbers, payment card numbers |
| Medium | JSON Web Tokens, `password=`, `api_key:`, `token=` style assignments, US phone numbers |
| Low | Email addresses |

Some checks are stricter than a pattern match, to keep false alarms down:

- Card numbers must pass the Luhn checksum, so most random 16-digit numbers are ignored.
- Social Security numbers must follow the issuing rules (no 000, 666 or 9xx area, no 00 group, no 0000 serial).
- Assignments like `password=` only count when the value has a digit or symbol and is not a placeholder such as `changeme`, `your_api_key`, `${DB_PASSWORD}` or `process.env.X`.
- When two findings overlap, the more severe one wins, so a password inside a URL is reported as a password and not as the email-looking text next to it.

## "Nothing leaves the browser"

The page ships with a Content Security Policy that sets `connect-src 'none'` and loads only its own script and stylesheet, so a browser running this page cannot make network requests from it. Checked in a headless browser: loading the page, running the sample, ticking boxes and copying produced zero requests.

That statement covers the page as served from this repo. If you copy the library into something else, what that does with the text is up to you.

## Tests

```
npm test
```

32 tests on Node's built-in test runner, run in CI on Node 18, 20 and 22. They cover every detector, the placeholder and checksum rules, overlap handling, offsets after emoji, redaction round trips (redacted text scans clean), and a pathological-input check.

The test keys are fake and built from pieces at run time (`test/fixtures.js`), so no complete key-shaped string sits in this repo. GitHub's push protection would, correctly, block one.

### What the performance test caught

The first version of the email and URL-password patterns had unbounded runs in them. On 120 KB of `a.a.a.a.` the email check alone took 8.5 seconds and the URL check 3.9, because the engine retried from every position. The page would have frozen on a big paste. Both patterns now cap how long each part can be (an email local part is at most 64 characters, for example), and the test fails if any detector takes more than two seconds on five nasty inputs.

## Honest limits

- **It is pattern matching.** It knows the formats listed above. A key from a service it does not know about, an internal token with no prefix, or a secret that is just a random-looking string with no `password=` in front of it will pass straight through.
- **A clean result is not a clearance.** "No known patterns matched" is all it can say.
- **Names, addresses and free text are out of scope.** It will not notice "Jane Doe lives at 12 Elm Street".
- **US-centric for personal data.** Phone and Social Security formats are US only. Cards are checked by checksum, so most card brands work, but nothing else international is covered.
- **All-letter passwords in assignments are missed on purpose.** `password=correcthorsebattery` has no digit or symbol, and treating every plain word as a password flags variable names constantly.
- **It does flag some harmless things.** Test cards like `4111 1111 1111 1111`, the AWS documentation example key, and variable values like `token_v2_beta` will light up. The "Redact" checkbox lets you keep one.
- **A second scan can find something new.** Redacting a secret changes what sits next to the text around it, so a match that was hidden by its neighbour (a Social Security number touching a dash, for example) can appear on a rescan. It showed up in about 2% of 20,000 random junk inputs, never in normal text, so rescan the redacted copy if it matters.
- **Redacting a copy does not un-leak the original.** If a real key was already pasted somewhere, rotate it.
- **It does not watch your clipboard.** You paste into the page. There is no browser extension and nothing intercepts a paste into other sites.
- **It runs on the main thread.** Tested to around 120 KB of hostile input in under two seconds. It has not been benchmarked on multi-megabyte pastes.
- **Only checked in headless Chrome.** The highlight overlay depends on the textarea and its backdrop wrapping identically, which should hold in other browsers but has not been tried in them.

## Layout

```
examples/
  index.html        the page
  app.js            page behaviour (DOM built with textContent only)
  style.css
  paste-guard.js    the library
test/
  fixtures.js       fake credentials, built at run time
  paste-guard.test.js
```

The library lives in `examples/` so the page can load it when this folder is deployed on its own.

## License

MIT. See [LICENSE](LICENSE).

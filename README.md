# kling-auth

Pure HTTP / Node.js **login + signup** for [Kling.ai](https://kling.ai).
No browser, no puppeteer. Sliding captcha is solved automatically via the
sibling package [`kling-captcha`](../kling-captcha).

## Features

- **`login(email, password)`** — email/password login, auto-retries with
  captcha if Kling returns `result: 400002`. Performs the STS exchange and
  returns a session object with cookies ready for `kling.ai` API calls.
- **`register(email, password, emailCode?)`** — full 10-step signup chain:
  emailValidation → checkEmailExist → captcha → checkPassword → sendEmailCode
  → register → STS. Prompts interactively for the email code when not supplied.
- **`registerAuto(email, password, imapPassword)`** — same as `register` but
  polls Gmail over IMAP for the verification code (requires optional
  `imap-simple` dependency).
- **`runCaptchaChain(email)`** — solve captcha + `checkEmailExist` only.
- **`genEmail(domain)`, `genPassword(len)`** — credential generators.
- **`generateForUrl(url, query, body)`** — `__NS_hxfalcon` signature generator
  used by `kling.ai` API calls (BLAKE2s + LFSR + ChaCha20 guard token).

## Install

```bash
# inside a workspace that also has ../kling-captcha
npm install
# or directly from git
npm install github:<you>/kling-auth github:<you>/kling-captcha
```

`kling-auth` declares `"kling-captcha": "file:../kling-captcha"` so the two
packages work side-by-side in this repo layout. When publishing, change this
to a real version or git URL.

## Quick start

```js
const { login, register, klingApi } = require('kling-auth');

// Login
const { ok, session } = await login('me@example.com', 'P@ssw0rd!');
if (!ok) throw new Error('login failed');

// Authenticated request
const bal = await klingApi(session, '/api/account/pointAndTicket');
console.log(bal.body);

// Register
const r = await register('newuser@example.com', 'StrongPass123!');
// → prompts for the 6-digit email code on stdin and completes signup
```

### Auto signup with IMAP (Gmail app password)

```js
const { registerAuto } = require('kling-auth');
await registerAuto('you@gmail.com', 'StrongPass123!', 'abcd efgh ijkl mnop');
```

### CLI examples

```bash
node examples/login.js    <email> <password>
node examples/register.js <email> <password> [emailCode]
node examples/register.js auto <email> <password> <imapPassword>
```

## Flow overview

```
register:
  1  POST kling.ai/api/account/email/validation
  2  POST id.kling.ai/.../checkEmailExist           → result 400002 (needs captcha)
 3-5  solveKlingCaptcha(captchaSession)             ← from kling-captcha
  6  POST id.kling.ai/.../checkEmailExist + token
  7  POST id.kling.ai/.../checkPassword
  8  POST id.kling.ai/.../email/code                → 6-digit code to inbox
  9  POST id.kling.ai/.../register/emailPassword
 10  GET  kling.ai/rest/infra/sts?authToken=...     → session cookies

login:
  1  POST id.kling.ai/.../login/emailPassword
       └─ if result 400002: solveKlingCaptcha(...) + retry
  2  GET  kling.ai/rest/infra/sts?authToken=...     → session cookies
```

## Files

| File | Purpose |
|------|---------|
| `src/login.js`    | `login()`, `klingApi()`, STS exchange |
| `src/register.js` | 10-step signup chain, IMAP code fetcher |
| `src/hxfalcon.js` | `__NS_hxfalcon` signature generator |
| `src/http.js`     | HTTPS client with keep-alive + HTTP CONNECT proxy |
| `src/config.js`   | Endpoints, user-agent, sid, language |
| `src/gen.js`      | Random email/password generators |

## Options

```js
login(email, password, {
    sts: true,       // also run STS exchange and populate cookies (default true)
    verbose: true,   // logs from captcha solver
});

// Configure an HTTP(S) proxy for all outgoing requests:
const { setProxy } = require('kling-auth');
setProxy('http://user:pass@host:port');
```

## Legal

For research and interoperability. You are responsible for complying with
Kling.ai's terms of service and applicable laws. Do not use this for
automated account abuse.

## License

MIT

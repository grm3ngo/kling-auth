'use strict';

const crypto = require('crypto');
const { URL, URLSearchParams } = require('url');
const readline = require('readline');

const { CFG } = require('./config');
const { httpRequest, downloadBuffer, setProxy } = require('./http');
const { solveKlingCaptcha, initJose } = require('kling-captcha');
const { generateForUrl } = require('./hxfalcon');

// =====================================================================
// Helpers
// =====================================================================

function buildUrl(base, path, extra = {}) {
    const u = new URL(path, base);
    // Generate hxfalcon signature for kling.ai API calls
    const hxfalcon = extra.__NS_hxfalcon || generateForUrl(base + path, {}, {});
    u.searchParams.set('__NS_hxfalcon', hxfalcon);
    u.searchParams.set('caver', String(CFG.caver));
    return u.toString();
}

function formBody(fields) {
    return new URLSearchParams(fields).toString();
}

const commonHeaders = (ct) => ({
    'Content-Type': ct || 'application/x-www-form-urlencoded;charset=UTF-8',
    'fe-id': crypto.randomBytes(12).toString('hex'),
    'fe-kpf': 'PC',
    'fe-kpn': 'KLING',
});

function promptInput(question) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    return new Promise(resolve => rl.question(question, ans => { rl.close(); resolve(ans); }));
}

function parseDid(headers) {
    const sc = headers['set-cookie'];
    if (!sc) return null;
    const m = (Array.isArray(sc) ? sc.join('; ') : sc).match(/did=([^;]+)/);
    return m ? m[1] : null;
}

// =====================================================================
// Chain Steps
// =====================================================================

// ---------- Step 1: emailValidation ----------

async function step_emailValidation(email, opts = {}) {
    console.log('\n[1/10] emailValidation');
    const url = buildUrl(CFG.baseUrl, '/api/account/email/validation', opts);
    const res = await httpRequest(url, {
        method: 'POST',
        headers: { ...commonHeaders('application/json') },
        body: JSON.stringify({ email }),
    });
    console.log('  status=%d  result=%s  data=%s', res.status, res.body?.result, res.body?.data);
    if (res.body?.data === false) throw new Error('Email validation rejected: ' + JSON.stringify(res.body));
    if (res.body?.data !== true) console.log('  ⚠ validation inconclusive (server error?), continuing...');
    return res;
}

// ---------- Step 2: checkEmailExist (triggers captcha) ----------

async function step_checkEmailExist(email, opts = {}) {
    console.log('\n[2/10] checkEmailExist (triggers captcha)');
    const url = buildUrl(CFG.idBaseUrl, '/pass/ksi18n/web/account/checkEmailExist', opts);
    const body = formBody({ sid: CFG.sid, email, language: CFG.language, isWebSig4: 'true' });
    const res = await httpRequest(url, { method: 'POST', headers: commonHeaders(), body });

    console.log('  result=%s', res.body?.result);

    if (res.body?.result === 400002) {
        const captchaUrl = res.body?.url || '';
        const m = captchaUrl.match(/captchaSession=([^&]+)/);
        const captchaSession = m ? decodeURIComponent(m[1]) : null;
        console.log('  captcha required  captchaSession=%s...', captchaSession?.substring(0, 40));
        return { needCaptcha: true, captchaSession, captchaUrl, did: parseDid(res.headers) };
    }
    if (res.body?.result === 1) {
        console.log('  email check passed without captcha');
        return { needCaptcha: false };
    }
    throw new Error('Unexpected checkEmailExist result: ' + JSON.stringify(res.body));
}

// ---------- Step 3–5: solve captcha via kling-captcha package ----------

async function step_solveCaptchaPackage(captchaSession) {
    console.log('\n[3-5/10] solving captcha via kling-captcha ...');
    const res = await solveKlingCaptcha(captchaSession, { verbose: true });
    if (!res.success) {
        console.log('  captcha verify failed result=%s desc=%s', res.result, res.desc);
    }
    return res;
}

// ---------- Step 6: checkEmailExist with captcha token ----------

async function step_checkEmailWithToken(email, captchaToken, verificationType, opts = {}) {
    console.log('\n[6/10] checkEmailExist (with captcha token)');
    const url = buildUrl(CFG.idBaseUrl, '/pass/ksi18n/web/account/checkEmailExist', opts);
    const body = formBody({
        sid: CFG.sid,
        email,
        language: CFG.language,
        isWebSig4: 'true',
        ztIdentityVerificationType: String(verificationType || 2),
        ztIdentityVerificationCheckToken: captchaToken,
    });
    const res = await httpRequest(url, { method: 'POST', headers: commonHeaders(), body });
    console.log('  result=%s', res.body?.result);
    if (res.body?.result !== 1) throw new Error('checkEmailWithToken failed: ' + JSON.stringify(res.body));
    return res;
}

// ---------- Step 7: checkPassword ----------

async function step_checkPassword(password, opts = {}) {
    console.log('\n[7/10] checkPassword');
    const url = buildUrl(CFG.idBaseUrl, '/pass/ksi18n/web/password/checkPassword', opts);
    const body = formBody({ sid: CFG.sid, password, language: CFG.language, isWebSig4: 'true' });
    const res = await httpRequest(url, { method: 'POST', headers: commonHeaders(), body });
    console.log('  result=%s', res.body?.result);
    if (res.body?.result !== 1) throw new Error('checkPassword failed: ' + JSON.stringify(res.body));
    return res;
}

// ---------- Step 8: sendEmailCode ----------

async function step_sendEmailCode(email, opts = {}) {
    console.log('\n[8/10] sendEmailCode');
    const url = buildUrl(CFG.idBaseUrl, '/pass/ksi18n/web/email/code', opts);
    const body = formBody({ sid: CFG.sid, email, type: '439', language: CFG.language, isWebSig4: 'true' });
    const res = await httpRequest(url, { method: 'POST', headers: commonHeaders(), body });
    console.log('  result=%s', res.body?.result);
    return res;
}

// ---------- Step 9: register ----------

async function step_register(email, password, emailCode, opts = {}) {
    console.log('\n[9/10] registerEmailPassword');
    const url = buildUrl(CFG.idBaseUrl, '/pass/ksi18n/web/register/emailPassword', opts);
    const body = formBody({
        sid: CFG.sid,
        email,
        emailCode,
        password,
        setCookie: 'true',
        language: CFG.language,
        isWebSig4: 'true',
    });
    const res = await httpRequest(url, { method: 'POST', headers: commonHeaders(), body });
    console.log('  result=%s', res.body?.result);
    return res;
}

// ---------- Step 10: STS exchange ----------

async function step_stsExchange(authToken, opts = {}) {
    console.log('\n[10/10] stsExchange');
    const u = new URL('/rest/infra/sts', CFG.baseUrl);
    u.searchParams.set('setRootDomain', 'true');
    u.searchParams.set('sid', CFG.sid);
    u.searchParams.set('authToken', authToken);
    u.searchParams.set('followUrl', 'https://passport.kuaishou.com/pc/account/passToken/result?successful=true&for=sts');
    u.searchParams.set('failUrl', 'https://passport.kuaishou.com/pc/account/passToken/result?successful=false&for=sts');
    const res = await httpRequest(u.toString(), { method: 'GET', headers: commonHeaders() });
    console.log('  status=%d', res.status);
    return res;
}

// =====================================================================
// IMAP Email Code Fetcher (optional — requires imap-simple)
// =====================================================================

async function fetchEmailCode(email, appPassword, opts = {}) {
    const imaps = require('imap-simple'); // lazy require
    const timeout = opts.timeout || 120000;
    const interval = opts.interval || 5000;
    const since = opts.since || new Date(Date.now() - 60000);

    const imapConfig = {
        imap: {
            user: email,
            password: appPassword,
            host: 'imap.gmail.com',
            port: 993,
            tls: true,
            tlsOptions: { rejectUnauthorized: false },
            authTimeout: 10000,
        },
    };

    const started = Date.now();
    console.log('  polling IMAP for verification code (timeout=%ds)...', timeout / 1000);

    while (Date.now() - started < timeout) {
        let connection;
        try {
            connection = await imaps.connect(imapConfig);
            await connection.openBox('INBOX');

            const sinceStr = since.toISOString().split('T')[0];
            const results = await connection.search(
                [['SINCE', sinceStr], ['OR', ['FROM', 'kling'], ['FROM', 'kuaishou']]],
                { bodies: ['TEXT', 'HEADER.FIELDS (FROM SUBJECT DATE)'], markSeen: false }
            );

            results.sort((a, b) => b.attributes.uid - a.attributes.uid);

            for (const msg of results) {
                const textPart = msg.parts.find(p => p.which === 'TEXT');
                if (!textPart) continue;
                const bodyText = textPart.body || '';

                const codeMatch = bodyText.match(/\b(\d{6})\b/);
                if (codeMatch) {
                    const emailDate = msg.attributes.date ? new Date(msg.attributes.date) : null;
                    if (emailDate && emailDate > since) {
                        await connection.end();
                        return codeMatch[1];
                    }
                }
            }

            await connection.end();
        } catch (e) {
            if (connection) try { await connection.end(); } catch {}
            if (Date.now() - started >= timeout) throw new Error('IMAP error: ' + e.message);
        }

        await new Promise(r => setTimeout(r, interval));
        process.stdout.write('.');
    }

    throw new Error('Timeout waiting for email verification code after ' + (timeout / 1000) + 's');
}

// =====================================================================
// Chain Runners
// =====================================================================

async function runCaptchaChain(email, opts = {}) {
    console.log('=== Kling.ai Captcha Chain ===');
    console.log('Email:', email);

    await initJose();

    await step_emailValidation(email, opts);

    const check = await step_checkEmailExist(email, opts);
    if (!check.needCaptcha) return { success: true, noCaptcha: true };
    if (!check.captchaSession) throw new Error('No captchaSession extracted');

    const solve = await step_solveCaptchaPackage(check.captchaSession);
    if (!solve.success) {
        console.log('\n⚠ Captcha not solved');
        return solve;
    }

    await step_checkEmailWithToken(email, solve.token, solve.type, opts);

    return { success: true, captchaToken: solve.token, verificationType: solve.type };
}

async function runFullChain(email, password, emailCode, opts = {}) {
    const t0 = Date.now();
    console.log('========================================');
    console.log('  Kling.ai Full Registration Chain');
    console.log('========================================');

    const captcha = await runCaptchaChain(email, opts);
    if (!captcha.success) return captcha;

    await step_checkPassword(password, opts);

    if (!emailCode) {
        await step_sendEmailCode(email, opts);
        console.log('\n⏳ Check your email for the 6-digit verification code.');
        emailCode = await promptInput('  Enter code: ');
        emailCode = emailCode.trim();
        if (!emailCode || !/^\d{6}$/.test(emailCode)) {
            return { success: false, error: 'Invalid email code: ' + emailCode, totalMs: Date.now() - t0 };
        }
    }

    const regRes = await step_register(email, password, emailCode, opts);
    const authToken = regRes.body?.['ksi18n.ai.portal.at'] || regRes.body?.authToken;

    if (authToken) {
        await step_stsExchange(authToken, opts);
    }

    const totalMs = Date.now() - t0;
    console.log('\n========================================');
    console.log('  Registration complete! (%dms)', totalMs);
    console.log('========================================');
    return { success: true, totalMs, registerResult: regRes.body };
}

async function runAutoRegister(email, password, imapPassword, opts = {}) {
    const t0 = Date.now();
    const lap = (label) => console.log('  ⏱ %s: %dms (total: %dms)', label, Date.now() - lastLap, Date.now() - t0);
    let lastLap = t0;
    const tick = () => { lastLap = Date.now(); };

    console.log('========================================');
    console.log('  Kling.ai AUTO Registration');
    console.log('  Email: %s', email);
    console.log('  Started: %s', new Date().toISOString());
    console.log('========================================');

    tick();
    const captcha = await runCaptchaChain(email, opts);
    lap('captcha-chain');
    if (!captcha.success) return { ...captcha, totalMs: Date.now() - t0 };

    tick();
    await step_checkPassword(password, opts);
    lap('check-password');

    tick();
    const codeSentAt = new Date();
    await step_sendEmailCode(email, opts);
    lap('send-email-code');

    console.log('\n[8.5/10] fetching email code via IMAP...');
    tick();
    const emailCode = await fetchEmailCode(email, imapPassword, { since: codeSentAt, timeout: 120000 });
    console.log('\n  got code: %s', emailCode);
    lap('fetch-email-code');

    tick();
    const regRes = await step_register(email, password, emailCode, opts);
    lap('register');

    const authToken = regRes.body?.['ksi18n.ai.portal.at'];
    const sessionToken = regRes.body?.['ksi18n.ai.portal_st'];

    if (authToken) {
        tick();
        await step_stsExchange(authToken, opts);
        lap('sts-exchange');
    }

    const totalMs = Date.now() - t0;
    console.log('\n========================================');
    console.log('  Registration complete!');
    console.log('  Total time: %dms (%.1fs)', totalMs, totalMs / 1000);
    console.log('========================================');
    return {
        success: regRes.body?.result === 1,
        totalMs,
        authToken,
        sessionToken,
        registerResult: regRes.body,
    };
}

// =====================================================================
// CLI
// =====================================================================

async function main() {
    const args = process.argv.slice(2);

    if (args[0] === 'step:captcha' && args[1]) {
        const result = await runCaptchaChain(args[1]);
        console.log('\n=== Result ===');
        console.log(JSON.stringify(result, null, 2));
    } else if (args[0] === 'step:register' && args.length >= 4) {
        const [, email, password, emailCode, captchaToken] = args;
        const opts = {};
        if (captchaToken) {
            await step_checkEmailWithToken(email, captchaToken, 2, opts);
            await step_checkPassword(password, opts);
            const regRes = await step_register(email, password, emailCode, opts);
            console.log('\n=== Result ===');
            console.log(JSON.stringify(regRes.body, null, 2));
        } else {
            const result = await runFullChain(email, password, emailCode, opts);
            console.log('\n=== Result ===');
            console.log(JSON.stringify(result, null, 2));
        }
    } else if (args[0] === 'auto' && args[1] && args[2] && args[3]) {
        const t0 = Date.now();
        const result = await runAutoRegister(args[1], args[2], args[3]);
        console.log('\n=== Result ===');
        console.log(JSON.stringify(result, null, 2));
        console.log('\nTotal wall time: %dms', Date.now() - t0);
    } else if (args[0] && args[1] && !args[0].startsWith('step:') && args[0] !== 'auto') {
        const result = await runFullChain(args[0], args[1], args[2] || '');
        console.log('\n=== Result ===');
        console.log(JSON.stringify(result, null, 2));
    } else if (args[0] && !args[0].startsWith('step:')) {
        const result = await runCaptchaChain(args[0]);
        console.log('\n=== Result ===');
        console.log(JSON.stringify(result, null, 2));
    } else {
        console.log(`
Kling.ai Pure HTTP Registration Chain
======================================

Usage:
  node register.js <email>                              Captcha chain only (steps 1-6)
  node register.js <email> <password>                   Full chain (will pause for email code)
  node register.js <email> <password> <emailCode>       Full chain with code
  node register.js step:captcha <email>                 Captcha solving only
  node register.js step:register <email> <pass> <code> [captchaToken]
  node register.js auto <email> <password> <imapPassword>   Auto with IMAP

Chain Steps:
  1. emailValidation        POST /api/account/email/validation
  2. checkEmailExist        POST /pass/ksi18n/web/account/checkEmailExist  → 400002 (captcha)
  3. getCaptchaConfig       POST /rest/zt/captcha/sliding/config
  4. encryptVerifyData      Jose.$encrypt(trajectory + fingerprint)
  5. submitCaptchaVerify    POST /rest/zt/captcha/sliding/kSecretApiVerify
  6. checkEmailWithToken    POST /pass/ksi18n/web/account/checkEmailExist  + captchaToken
  7. checkPassword          POST /pass/ksi18n/web/password/checkPassword
  8. sendEmailCode          POST /pass/ksi18n/web/email/code
  9. register               POST /pass/ksi18n/web/register/emailPassword
 10. stsExchange            GET  /rest/infra/sts
`);
    }
}

if (require.main === module) {
    main().catch((err) => {
        console.error('\nFATAL:', err.message);
        process.exitCode = 1;
    });
}

module.exports = {
    runCaptchaChain,
    runFullChain,
    runAutoRegister,
    step_emailValidation,
    step_checkEmailExist,
    step_solveCaptchaPackage,
    step_checkEmailWithToken,
    step_checkPassword,
    step_sendEmailCode,
    step_register,
    step_stsExchange,
};

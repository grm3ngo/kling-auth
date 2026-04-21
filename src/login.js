'use strict';

/**
 * Kling.ai Login (Pure HTTP)
 * ===========================
 *
 * Flow:
 *   1. POST id.kling.ai/pass/ksi18n/web/login/emailPassword  â†’ tokens
 *      (portal_st, portal.at, passToken, ssecurity, userId)
 *   2. GET  kling.ai/rest/infra/sts?authToken=...            â†’ 302, sets cookies
 *
 * Automatically re-solves the sliding captcha (via `kling-captcha`) if the
 * server returns result=400002 on the login call.
 *
 * Exports:
 *   - login(email, password, opts?)  â†’ { ok, session, result }
 *   - klingApi(session, path, opts?) â†’ authenticated request helper
 */

const https = require('https');
const http = require('http');
const crypto = require('crypto');
const { URL, URLSearchParams } = require('url');
const { solveKlingCaptcha } = require('kling-captcha');
const { CFG } = require('./config');

const agent = new https.Agent({ keepAlive: true, maxSockets: 10 });

function request(url, opts = {}) {
    return new Promise((resolve, reject) => {
        const u = new URL(url);
        const headers = { 'User-Agent': CFG.userAgent, ...opts.headers };
        if (opts.body && !headers['Content-Length']) {
            headers['Content-Length'] = Buffer.byteLength(opts.body);
        }
        const reqOpts = {
            method: opts.method || 'GET',
            headers,
            agent: u.protocol === 'https:' ? agent : undefined,
        };
        const proto = u.protocol === 'https:' ? https : http;
        const req = proto.request(url, reqOpts, (res) => {
            const chunks = [];
            res.on('data', c => chunks.push(c));
            res.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8');
                let body;
                try { body = JSON.parse(raw); } catch { body = raw; }
                resolve({
                    status: res.statusCode,
                    headers: res.headers,
                    cookies: res.headers['set-cookie'] || [],
                    body,
                    location: res.headers.location,
                });
            });
        });
        req.setTimeout(30000, () => { req.destroy(); reject(new Error('Timeout: ' + url)); });
        req.on('error', reject);
        if (opts.body) req.write(opts.body);
        req.end();
    });
}

function mergeCookies(existing, newCookies) {
    const map = {};
    (existing || '').split('; ').forEach(c => {
        const [k, ...v] = c.split('=');
        if (k) map[k.trim()] = v.join('=');
    });
    for (const raw of newCookies) {
        const [pair] = raw.split(';');
        const [k, ...v] = pair.split('=');
        if (k) map[k.trim()] = v.join('=');
    }
    return Object.entries(map).map(([k, v]) => `${k}=${v}`).join('; ');
}

function extractCaptchaSession(body) {
    const url = body?.url || '';
    const m = url.match(/captchaSession=([^&]+)/);
    return m ? decodeURIComponent(m[1]) : null;
}

async function step_login(email, password, extra = {}) {
    const params = {
        sid: CFG.sid,
        email,
        password,
        language: CFG.language,
        ...extra,
    };
    return request(`${CFG.idBaseUrl}/pass/ksi18n/web/login/emailPassword`, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            'Accept': '*/*',
            'Origin': CFG.baseUrl,
            'Referer': CFG.baseUrl + '/',
            'fe-kpf': 'PC',
            'fe-kpn': 'KLING',
        },
        body: new URLSearchParams(params).toString(),
    });
}

async function step_stsExchange(session) {
    const stsUrl = `${CFG.baseUrl}/rest/infra/sts?setRootDomain=true&sid=${CFG.sid}` +
        `&authToken=${encodeURIComponent(session.portalAt)}`;

    const res1 = await request(stsUrl, {
        headers: {
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Referer': CFG.baseUrl + '/',
        },
    });
    if (res1.cookies.length) {
        session.cookies = mergeCookies(session.cookies, res1.cookies);
    }
    if (res1.location) {
        const res2 = await request(res1.location, {
            headers: {
                'Accept': 'text/html,application/xhtml+xml,*/*',
                'Referer': CFG.baseUrl + '/',
            },
        });
        if (res2.cookies.length) {
            session.cookies = mergeCookies(session.cookies, res2.cookies);
        }
    }
}

/**
 * Log in to Kling.ai. Auto-solves sliding captcha if required.
 *
 * @param {string} email
 * @param {string} password
 * @param {object} [opts]
 * @param {boolean} [opts.sts=true]     run STS exchange to populate cookies
 * @param {boolean} [opts.verbose=true]
 * @returns {Promise<{ok:boolean, session?:object, result?:any, captchaError?:any}>}
 */
async function login(email, password, opts = {}) {
    if (!email || !password) throw new Error('login: email and password are required');

    let res = await step_login(email, password);

    if (res.body?.result === 400002) {
        const captchaSession = extractCaptchaSession(res.body);
        if (!captchaSession) throw new Error('login: 400002 without captchaSession');
        const solved = await solveKlingCaptcha(captchaSession, { verbose: opts.verbose !== false });
        if (!solved.success) return { ok: false, result: res.body, captchaError: solved };
        res = await step_login(email, password, {
            ztIdentityVerificationType: String(solved.type || 2),
            ztIdentityVerificationCheckToken: solved.token,
        });
    }

    if (res.body?.result !== 1) return { ok: false, result: res.body };

    const session = {
        email,
        portalSt: res.body['ksi18n.ai.portal_st'],
        portalAt: res.body['ksi18n.ai.portal.at'],
        passToken: res.body.passToken,
        ssecurity: res.body.ssecurity,
        userId: String(res.body.userId || ''),
        cookies: '',
    };

    if (opts.sts !== false) await step_stsExchange(session);

    return { ok: true, session, result: res.body };
}

function klingApi(session, path, opts = {}) {
    const headers = {
        'Accept': 'application/json, text/plain, */*',
        'Origin': CFG.baseUrl,
        'Referer': CFG.baseUrl + '/',
        'Accept-Language': 'en-US,en;q=0.5',
        ...opts.headers,
    };
    if (session?.cookies) headers['Cookie'] = session.cookies;
    return request(`${CFG.baseUrl}${path}`, { ...opts, headers });
}

function genDeviceId() {
    return 'web_' + crypto.randomBytes(16).toString('hex').slice(0, 36);
}

module.exports = {
    login,
    klingApi,
    step_login,
    step_stsExchange,
    mergeCookies,
    genDeviceId,
    request,
};
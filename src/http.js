'use strict';

const https = require('https');
const http = require('http');
const tls = require('tls');
const { URL } = require('url');
const { CFG } = require('./config');

// ─── Keep-alive agents ──────────────────────────────────────────────
const httpAgent = new http.Agent({ keepAlive: true, maxSockets: 20 });
const httpsAgent = new https.Agent({ keepAlive: true, maxSockets: 20 });

// ─── Proxy ──────────────────────────────────────────────────────────
let _proxy = null;

function setProxy(proxyUrl) {
    if (!proxyUrl) { _proxy = null; return; }
    const u = new URL(proxyUrl);
    _proxy = {
        host: u.hostname,
        port: parseInt(u.port, 10) || 8080,
        auth: u.username ? `${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}` : null,
    };
}

function proxyConnect(targetHost, targetPort) {
    return new Promise((resolve, reject) => {
        const opts = {
            host: _proxy.host,
            port: _proxy.port,
            method: 'CONNECT',
            path: `${targetHost}:${targetPort}`,
            headers: { Host: `${targetHost}:${targetPort}` },
        };
        if (_proxy.auth) opts.headers['Proxy-Authorization'] = 'Basic ' + Buffer.from(_proxy.auth).toString('base64');
        const req = http.request(opts);
        req.on('connect', (res, socket) => {
            if (res.statusCode !== 200) { socket.destroy(); return reject(new Error(`Proxy CONNECT ${res.statusCode}`)); }
            const tlsSock = tls.connect({ socket, host: targetHost, servername: targetHost });
            tlsSock.on('secureConnect', () => resolve(tlsSock));
            tlsSock.on('error', reject);
        });
        req.on('error', reject);
        req.setTimeout(15000, () => { req.destroy(); reject(new Error('Proxy connect timeout')); });
        req.end();
    });
}

// ─── HTTP Client ────────────────────────────────────────────────────

async function httpRequest(url, opts = {}, retries = 2) {
    const urlObj = new URL(url);
    const isHttps = urlObj.protocol === 'https:';

    const headers = {
        'Accept': 'application/json, text/plain, */*',
        'User-Agent': CFG.userAgent,
        'Origin': 'https://kling.ai',
        'Referer': 'https://kling.ai/',
        ...opts.headers,
    };

    if (opts.body && !headers['Content-Length']) {
        headers['Content-Length'] = Buffer.byteLength(opts.body);
    }

    let socket = null;
    try {
        if (_proxy && isHttps) {
            socket = await proxyConnect(urlObj.hostname, parseInt(urlObj.port, 10) || 443);
        }
    } catch (err) {
        if (retries > 0) return httpRequest(url, opts, retries - 1);
        throw err;
    }

    return new Promise((resolve, reject) => {
        const reqOpts = { method: opts.method || 'GET', headers };
        if (socket) {
            reqOpts.socket = socket;
            reqOpts.agent = false;
        } else {
            reqOpts.agent = isHttps ? httpsAgent : httpAgent;
        }
        const proto = isHttps ? https : http;
        const req = proto.request(url, reqOpts, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const raw = Buffer.concat(chunks).toString('utf8');
                let body;
                try { body = JSON.parse(raw); } catch { body = raw; }
                resolve({ status: res.statusCode, headers: res.headers, body });
            });
        });
        req.setTimeout(30000, () => { req.destroy(); reject(new Error('Request timeout: ' + url)); });
        req.on('error', (err) => {
            if (retries > 0) {
                setTimeout(() => httpRequest(url, opts, retries - 1).then(resolve, reject), 500);
            } else reject(err);
        });
        if (opts.body) req.write(opts.body);
        req.end();
    });
}

// ─── Binary Download ────────────────────────────────────────────────

async function downloadBuffer(url, headers = {}) {
    const urlObj = new URL(url);
    const reqHeaders = {
        'User-Agent': CFG.userAgent,
        'Accept': 'image/webp,image/apng,image/*,*/*;q=0.8',
        ...headers,
    };

    let socket = null;
    if (_proxy && urlObj.protocol === 'https:') {
        socket = await proxyConnect(urlObj.hostname, parseInt(urlObj.port, 10) || 443);
    }

    return new Promise((resolve, reject) => {
        const handleRes = (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
                return downloadBuffer(res.headers.location, headers).then(resolve, reject);
            }
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => resolve(Buffer.concat(chunks)));
        };

        const reqOpts = { headers: reqHeaders };
        if (socket) {
            reqOpts.socket = socket;
            reqOpts.agent = false;
        } else {
            reqOpts.agent = urlObj.protocol === 'https:' ? httpsAgent : httpAgent;
        }
        const proto = urlObj.protocol === 'https:' ? https : http;
        const req = proto.get(url, reqOpts, handleRes);
        req.on('error', reject);
    });
}

module.exports = { httpRequest, downloadBuffer, setProxy };

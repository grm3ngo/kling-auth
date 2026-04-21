'use strict';

const { login } = require('..');

async function main() {
    const email = process.argv[2] || process.env.KLING_EMAIL;
    const password = process.argv[3] || process.env.KLING_PASSWORD;
    if (!email || !password) {
        console.error('Usage: node examples/login.js <email> <password>');
        process.exit(1);
    }

    const res = await login(email, password);
    if (!res.ok) {
        console.error('Login failed:', JSON.stringify(res.result, null, 2));
        process.exit(1);
    }

    console.log('✅ Logged in');
    console.log('  userId:   %s', res.session.userId);
    console.log('  portalAt: %s...', res.session.portalAt?.slice(0, 40));
    console.log('  cookies:  %d chars', res.session.cookies.length);
}

main().catch(err => { console.error('FATAL:', err); process.exit(1); });

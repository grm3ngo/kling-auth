'use strict';

/**
 * Register a new Kling.ai account.
 *
 *   node examples/register.js <email> <password>                # interactive (prompts for code)
 *   node examples/register.js <email> <password> <code>         # with known email code
 *   node examples/register.js auto <email> <password> <imapPwd> # auto via IMAP (gmail app password)
 */

const { register, registerAuto, genEmail, genPassword } = require('..');

async function main() {
    const [mode, ...rest] = process.argv.slice(2);

    if (mode === 'auto' && rest.length >= 3) {
        const [email, password, imapPwd] = rest;
        const r = await registerAuto(email, password, imapPwd);
        console.log(JSON.stringify(r, null, 2));
        return;
    }

    if (!mode) {
        console.log('Tip: you can generate credentials with:');
        console.log('  const { genEmail, genPassword } = require("kling-auth");');
        console.log('  genEmail("your-domain.com") / genPassword(14)');
        console.log('');
        console.log('Example:', genEmail('example.com'), '/', genPassword(14));
        return;
    }

    const [email, password, emailCode] = [mode, rest[0], rest[1]];
    if (!email || !password) {
        console.error('Usage: node examples/register.js <email> <password> [emailCode]');
        process.exit(1);
    }
    const r = await register(email, password, emailCode || '');
    console.log(JSON.stringify(r, null, 2));
}

main().catch(err => { console.error('FATAL:', err); process.exit(1); });

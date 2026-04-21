'use strict';

/**
 * kling-auth
 * ==========
 * Login + Signup for Kling.ai via pure HTTP.
 * Captcha solving is delegated to the sibling `kling-captcha` package.
 */

const { login, klingApi, step_login, step_stsExchange } = require('./src/login');
const {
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
    step_stsExchange: step_stsExchangeReg,
} = require('./src/register');
const { genEmail, genPassword } = require('./src/gen');
const { generateHxFalcon, generateForUrl } = require('./src/hxfalcon');
const { setProxy } = require('./src/http');
const { CFG } = require('./src/config');

module.exports = {
    // Login
    login,
    klingApi,

    // Signup (registration)
    register: runFullChain,              // interactive: prompts for email code
    registerWithCode: runFullChain,      // same fn, when emailCode passed
    registerAuto: runAutoRegister,       // auto-fetch via IMAP
    runCaptchaChain,                     // just solve captcha + checkEmailExist

    // Helpers
    genEmail,
    genPassword,
    setProxy,
    generateHxFalcon,
    generateForUrl,
    CFG,

    // Step-level (advanced)
    steps: {
        // login
        step_login,
        step_stsExchangeLogin: step_stsExchange,
        // register
        step_emailValidation,
        step_checkEmailExist,
        step_solveCaptchaPackage,
        step_checkEmailWithToken,
        step_checkPassword,
        step_sendEmailCode,
        step_register,
        step_stsExchangeRegister: step_stsExchangeReg,
    },
};

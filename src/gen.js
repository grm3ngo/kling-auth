'use strict';

const crypto = require('crypto');

const _FIRST = ['james','john','robert','michael','david','william','richard','joseph','thomas','charles','daniel','matthew','anthony','mark','steven','paul','andrew','kevin','brian','emma','olivia','sophia','isabella','mia','charlotte','amelia','harper','evelyn','abigail','emily','elizabeth','sarah','jessica','ashley','jennifer','amanda','stephanie','nicole','alex','jordan','taylor','casey','riley','morgan','avery','parker','quinn','drew'];
const _LAST = ['smith','johnson','williams','brown','jones','garcia','miller','davis','martinez','wilson','anderson','taylor','thomas','moore','jackson','martin','lee','thompson','white','harris','clark','lewis','walker','young','allen','king','wright','hill','scott','green','adams','baker','hall','nelson','carter','mitchell','turner','phillips','campbell','parker','evans','collins','stewart','morris','rogers','reed','cook'];
const _SEP = ['.', '_', ''];

function genEmail(domain) {
    const f = _FIRST[crypto.randomInt(_FIRST.length)];
    const l = _LAST[crypto.randomInt(_LAST.length)];
    const s = _SEP[crypto.randomInt(_SEP.length)];
    const n = crypto.randomInt(10, 999);
    const pats = [`${f}${s}${l}${n}`, `${f}${l[0]}${n}`, `${f}${n}${s}${l}`, `${l}${s}${f}${n}`];
    return `${pats[crypto.randomInt(pats.length)]}@${domain}`;
}

function genPassword(len = 14) {
    const U = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', L = 'abcdefghijklmnopqrstuvwxyz';
    const D = '0123456789', S = '@#$!&';
    const all = U + L + D + S;
    const p = [U[crypto.randomInt(U.length)], L[crypto.randomInt(L.length)],
               D[crypto.randomInt(D.length)], S[crypto.randomInt(S.length)]];
    for (let i = p.length; i < len; i++) p.push(all[crypto.randomInt(all.length)]);
    for (let i = p.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [p[i], p[j]] = [p[j], p[i]]; }
    return p.join('');
}

module.exports = { genEmail, genPassword };

// TP 1 : Tests de sécurité pour l'application vulnérable

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { creerApp } from './vulnerable/app.js';

let serveur;
let baseUrl;

before(async () => {
    serveur = await creerApp();
    await new Promise((resolve) => serveur.listen(0, '127.0.0.1', resolve));
    const { port } = serveur.address();
    baseUrl = `http://127.0.0.1:${port}`;
});

after(async () => {
    await new Promise((resolve) => serveur.close(resolve));
});

async function login(login, motDePasse) {
    const res = await fetch(`${baseUrl}/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ login, motDePasse }),
    });
    assert.equal(res.status, 200);
    const cookie = res.headers.get('set-cookie')?.split(';')[0];
    assert.ok(cookie, 'Cookie sid manquant');
    return cookie;
}

test('Controle d acces (IDOR) : awa (id=1) ne doit pas acceder a la note de moussa (id=2)', async () => {
    const cookieAwa = await login('awa', 'Soleil-Bamako-2026');
    const res = await fetch(`${baseUrl}/notes/2`, {
        headers: { Cookie: cookieAwa },
    });
    assert.equal(res.status, 200);
    const notes = await res.json();
    assert.deepEqual(notes, []);
});

test('Injection SQL : une charge UNION SELECT sur /notes/ doit etre bloquee', async () => {
    const cookieAwa = await login('awa', 'Soleil-Bamako-2026');
    const injection = encodeURIComponent('-1 UNION SELECT id, 1, login, mdp FROM etudiants');
    const res = await fetch(`${baseUrl}/notes/${injection}`, {
        headers: { Cookie: cookieAwa },
    });
    assert.equal(res.status, 400);
});

test('XSS reflechi : /recherche doit echapper les balises HTML', async () => {
    const chargeUtile = '<script>alert("xss")</script>';
    const res = await fetch(`${baseUrl}/recherche?q=${encodeURIComponent(chargeUtile)}`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.equal(
        html,
        '<h1>Résultats pour &lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;</h1>'
    );
});
import http from 'node:http';
import { randomUUID, createHmac, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import jwt from 'jsonwebtoken';
import { creerBase } from '../db.js';

const SESSION_SECRET = process.env.SESSION_SECRET;
const PAIEMENT_SECRET = process.env.PAIEMENT_SECRET;

if (!SESSION_SECRET || !PAIEMENT_SECRET) {
  throw new Error('Définissez SESSION_SECRET et PAIEMENT_SECRET dans .env');
}

const EXPIRES_IN = '30m';

const MAX_TENTATIVES = 3;
const FENETRE_MS = 15 * 60 * 1000;

function echapperHtml(texte) {
  return String(texte)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function signerCharge(chargeBrute) {
  return createHmac('sha256', PAIEMENT_SECRET).update(chargeBrute).digest('hex');
}

function verifierSignatureCharge(chargeBrute, signatureRecue) {
  if (typeof signatureRecue !== 'string' || !signatureRecue) return false;
  const attendue = Buffer.from(signerCharge(chargeBrute), 'utf8');
  const recue = Buffer.from(signatureRecue, 'utf8');
  if (attendue.length !== recue.length) return false;
  return timingSafeEqual(attendue, recue);
}

export async function creerApp() {
  const db = await creerBase((mdp) => argon2.hash(mdp));
  const jetonsRevoques = new Set();
  const tentativesLogin = new Map(); // cle -> { count, resetAt }

  function creerJeton(userId) {
    return jwt.sign({ sub: userId, jti: randomUUID() }, SESSION_SECRET, { expiresIn: EXPIRES_IN });
  }

  function verifierJeton(token) {
    if (!token) return null;
    try {
      const payload = jwt.verify(token, SESSION_SECRET);
      if (!payload?.jti || jetonsRevoques.has(payload.jti)) return null;
      return payload;
    } catch {
      return null;
    }
  }

  function revoquerJeton(token) {
    if (!token) return;
    const decode = jwt.decode(token);
    if (decode?.jti) jetonsRevoques.add(decode.jti);
  }

  function verifierLimiteLogin(cle, maintenant = Date.now()) {
    const entry = tentativesLogin.get(cle);
    if (!entry) return { bloque: false };
    if (maintenant >= entry.resetAt) {
      tentativesLogin.delete(cle);
      return { bloque: false };
    }
    if (entry.count >= MAX_TENTATIVES) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - maintenant) / 1000));
      return { bloque: true, retryAfterSec };
    }
    return { bloque: false };
  }

  function enregistrerEchecLogin(cle, maintenant = Date.now()) {
    const entry = tentativesLogin.get(cle);
    if (!entry || maintenant >= entry.resetAt) {
      tentativesLogin.set(cle, { count: 1, resetAt: maintenant + FENETRE_MS });
    } else {
      entry.count += 1;
    }
  }

  return http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    let corps = '';
    for await (const c of req) corps += c;
    const json = (code, obj, extraHeaders = {}) => {
      res.writeHead(code, { 'Content-Type': 'application/json', ...extraHeaders });
      res.end(JSON.stringify(obj));
    };

    const sid = /sid=([^;]+)/.exec(req.headers.cookie ?? '')?.[1];
    const session = verifierJeton(sid);
    const userId = session?.sub;

    try {
      if (req.method === 'POST' && url.pathname === '/login') {
        const { login, motDePasse } = JSON.parse(corps);
        const ip = req.socket.remoteAddress ?? 'local';
        const cleLimite = `${ip}:${String(login ?? '')}`;

        const etatLimite = verifierLimiteLogin(cleLimite);
        if (etatLimite.bloque) {
          return json(
            429,
            { erreur: 'trop de tentatives, réessayez plus tard' },
            { 'Retry-After': String(etatLimite.retryAfterSec) }
          );
        }

        const u = db.prepare('SELECT * FROM etudiants WHERE login = ?').get(login);
        if (!u || !(await argon2.verify(u.mdp, motDePasse))) {
          enregistrerEchecLogin(cleLimite);
          return json(401, { erreur: 'refusé' });
        }

        tentativesLogin.delete(cleLimite);
        const token = creerJeton(u.id);
        res.setHeader(
          'Set-Cookie',
          `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=1800`
        );
        return json(200, { ok: true });
      }

      if (req.method === 'POST' && url.pathname === '/logout') {
        revoquerJeton(sid);
        res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
        return json(200, { ok: true });
      }

      if (url.pathname.startsWith('/notes/')) {
        if (!userId) return json(401, { erreur: 'non connecté' });
        const id = decodeURIComponent(url.pathname.slice(7));

        if (!/^\d+$/.test(id)) {
          return json(400, { erreur: 'identifiant invalide' });
        }
        const lignes = db
          .prepare('SELECT * FROM notes WHERE id = ? AND etudiant_id = ?')
          .all(id, userId);
        return json(200, lignes);
      }

      if (url.pathname === '/recherche') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(`<h1>Résultats pour ${echapperHtml(url.searchParams.get('q') ?? '')}</h1>`);
      }

      if (req.method === 'POST' && url.pathname === '/paiement/notification') {
        const signatureRecue = req.headers['x-signature'];
        if (!verifierSignatureCharge(corps, signatureRecue)) {
          return json(401, { erreur: 'signature invalide' });
        }
        const { reference } = JSON.parse(corps);
        db.prepare("UPDATE paiements SET statut='PAYE' WHERE reference=?").run(reference);
        return json(200, { ok: true });
      }

      json(404, { erreur: 'introuvable' });
    } catch (e) {
      json(500, { erreur: e.message, pile: e.stack });
    }
  });
}
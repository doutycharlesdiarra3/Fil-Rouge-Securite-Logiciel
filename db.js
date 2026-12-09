import { DatabaseSync } from 'node:sqlite';

export async function creerBase(hacher) {
  const db = new DatabaseSync(':memory:');
  db.exec(`
    CREATE TABLE etudiants(id INTEGER PRIMARY KEY, login TEXT UNIQUE, mdp TEXT);
    CREATE TABLE notes(id INTEGER PRIMARY KEY, etudiant_id INTEGER, matiere TEXT, note REAL);
    CREATE TABLE paiements(reference TEXT PRIMARY KEY, montant INTEGER, statut TEXT);
  `);
  const u = db.prepare('INSERT INTO etudiants VALUES (?,?,?)');
  u.run(1, 'awa', await hacher('Soleil-Bamako-2026'));
  u.run(2, 'moussa', await hacher('Fleuve-Niger-2026'));
  db.exec(`INSERT INTO notes VALUES (1,1,'Securite',15),(2,2,'Securite',9);
           INSERT INTO paiements VALUES ('INS-001',50000,'EN_ATTENTE');`);
  return db;
}

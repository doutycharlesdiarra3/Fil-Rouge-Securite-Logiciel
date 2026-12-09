import { creerApp } from './vulnerable/app.js';
// Écoute locale uniquement : ne jamais exposer cette application.
// await creerApp().listen(3001, '127.0.0.1', () => console.log('http://127.0.0.1:3001'));
const app = await creerApp();
app.listen(3001, '127.0.0.1', () => console.log('http://127.0.0.1:3001'));


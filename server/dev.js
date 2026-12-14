import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import app from './app.js';

const dist = path.resolve('web/dist');
if (fs.existsSync(dist)) {
  app.use(express.static(dist));
  app.get('*', (req, res) => res.sendFile(path.join(dist, 'index.html')));
}
const port = Number(process.env.PORT) || 3000;
app.listen(port, () => console.log(`API siap di http://localhost:${port}`));

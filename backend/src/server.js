import express from 'express';
import cors from 'cors';
import bodyParser from 'body-parser';
import threatIntelRouter from './routes/threatIntel.js';
import accountsRouter from './routes/accounts.js';

const app = express();
const port = process.env.PORT || 4000;

app.use(cors());
app.use(bodyParser.json());
app.use('/api/threat-intel', threatIntelRouter);
app.use('/api/accounts', accountsRouter);

app.get('/', (req, res) => {
  res.json({ service: 'CyberGuard AI backend', status: 'online' });
});

app.listen(port, () => {
  console.log(`CyberGuard AI backend listening on http://localhost:${port}`);
});

import { createServer } from './app.js';

const port = Number(process.env.PORT || 8080);
const host = process.env.HOST || '127.0.0.1';
const server = createServer({ log: (...a) => console.error(...a) });
server.listen(port, host, () => {
  console.log(`ratchet-chat relay listening on http://${host}:${port}`);
});

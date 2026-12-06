// Command-line demo: starts a relay on a random port, connects two clients,
// exchanges a few messages and prints what each side and the server saw.
import { createServer } from '../server/app.js';
import { ChatClient } from '../src/protocol/client.js';

const server = createServer();
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const url = `ws://127.0.0.1:${server.address().port}/ws`;
const alice = await ChatClient.create({ url, user: 'alice' });
const bob = await ChatClient.create({ url, user: 'bob' });
await alice.connect();
await bob.connect();
const got = [];
const done = new Promise((resolve) => {
  const onMsg = (who) => (m) => { got.push(`${who} received from ${m.from}: "${m.text}"`); if (got.length === 4) resolve(); };
  alice.on('message', onMsg('alice'));
  bob.on('message', onMsg('bob'));
});
let firstWire;
alice.on('sent', (s) => { firstWire = firstWire || s.env; });
await alice.sendText('bob', 'Hello Bob, this is end-to-end encrypted.');
await bob.sendText('alice', 'Hi Alice, the relay only sees ciphertext.');
await alice.sendText('bob', 'Each message uses a fresh key.');
await bob.sendText('alice', 'And a new DH ratchet step on every reply.');
await done;
for (const g of got) console.log(g);
console.log('\nFirst envelope as the relay saw it:');
console.log(JSON.stringify(firstWire, null, 2));
console.log('\nSafety number (alice view):', await alice.party.safetyNumberWith('bob'));
console.log('Safety number (bob view):  ', await bob.party.safetyNumberWith('alice'));
console.log('\nRelay stats:', JSON.stringify(server.relay.stats));
alice.close();
bob.close();
server.close();
setTimeout(() => process.exit(0), 100);

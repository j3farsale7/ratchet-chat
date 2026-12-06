// Keeps each user's Party in IndexedDB. Private keys are non-extractable
// CryptoKey objects; IndexedDB stores them by structured clone, so the raw key
// bytes are never visible to script.

const DB = 'ratchet-chat';
const STORE = 'parties';

function open() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx(mode, fn) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => { db.close(); resolve(req && req.result); };
    t.onerror = () => { db.close(); reject(t.error); };
  });
}

export const loadParty = (user) => tx('readonly', (s) => s.get(user));
export const saveParty = (user, snap) => tx('readwrite', (s) => s.put(snap, user));

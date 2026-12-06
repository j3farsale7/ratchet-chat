// Seeded random conversations between two JavaScript parties.
import { test } from 'node:test';
import { Party } from '../src/protocol/session.js';
import { runScenario, addStats, jsEndpoint } from './scenario.js';
import { SEED, SCALE } from './helpers.js';

const SCENARIOS = Math.round(150 * SCALE);

test(`random adversarial conversations, JS to JS (${SCENARIOS} scenarios)`, async (t) => {
  const total = {};
  for (let i = 0; i < SCENARIOS; i++) {
    const a = await Party.create({ opkCount: 2 });
    const b = await Party.create({ opkCount: 2 });
    const useOpk = i % 2 === 0;
    await a.startSession('bob', b.bundleWith(useOpk ? b.publishable().opks[0] : null));
    addStats(total, await runScenario(SEED + i, jsEndpoint('alice', a), jsEndpoint('bob', b)));
  }
  t.diagnostic(`STATS random-js ${JSON.stringify({ scenarios: SCENARIOS, ...total })}`);
});

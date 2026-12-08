import { bench } from '@paulmillr/jsbt/benchmark.js';
import { mnemonicToSeed, mnemonicToSeedSync } from '../index.js';

(async () => {
  const mn = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
  const pass = 'password';
  await bench('mnemonicToSeed', () => mnemonicToSeed(mn, pass))
  await bench('mnemonicToSeedSync', () => mnemonicToSeedSync(mn, pass))
})();
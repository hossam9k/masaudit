import { readCard } from './emv';

export async function charge() {
  const card = await readCard();
  console.log('pan:', card.pan);
  console.log(`track2 ${card.track2}`);
  console.warn('PIN block =', card.block);
}

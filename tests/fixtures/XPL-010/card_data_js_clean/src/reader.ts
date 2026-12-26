import { readCard } from './emv';

export async function charge() {
  const card = await readCard();
  console.log('pan:', maskPan(card.pan));
  console.log(`card ending ${card.last4}`);
  console.log('card number length', card.cardNumber.length);
}

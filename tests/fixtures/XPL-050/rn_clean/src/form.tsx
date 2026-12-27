import AsyncStorage from '@react-native-async-storage/async-storage';

export function pay(cvv: string) {
  const body = { cvv, orderId: nextId(), properties: { cvv: 'string' } };
  AsyncStorage.setItem('lastPaymentId', body.orderId);
  AsyncStorage.setItem('cvvRequired', 'true');
  return fetch('https://api.example.com/pay', { method: 'POST', body: JSON.stringify(body) });
}

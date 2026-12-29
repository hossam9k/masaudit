import { Linking } from 'react-native';

Linking.addEventListener('url', ({ url }) => {
  const next = new URL(url).searchParams.get('next');
  if (new URL(next).host.includes('bank.com')) {
    Linking.openURL(next);
  }
});

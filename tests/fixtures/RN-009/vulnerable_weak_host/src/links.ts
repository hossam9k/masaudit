import { Linking } from 'react-native';

Linking.addEventListener('url', ({ url }) => {
  const target = new URL(url).searchParams.get('next');
  const host = new URL(target).hostname;
  if (host.endsWith('bank.com')) {
    Linking.openURL(target);
  }
});

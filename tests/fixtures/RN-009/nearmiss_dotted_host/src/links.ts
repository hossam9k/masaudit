import { Linking } from 'react-native';

const allowedHosts = ['www.bank.com', 'help.bank.com'];

Linking.addEventListener('url', ({ url }) => {
  const target = new URL(url).searchParams.get('next');
  const host = new URL(target).hostname;
  if (host === 'bank.com' || host.endsWith('.bank.com')) {
    Linking.openURL(target);
  }
});

Linking.addEventListener('url', ({ url }) => {
  const next = new URL(url).searchParams.get('help');
  if (allowedHosts.includes(new URL(next).hostname)) {
    Linking.openURL(next);
  }
});

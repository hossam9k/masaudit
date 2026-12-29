import * as Sentry from '@sentry/react-native';

Sentry.init({
  replaysSessionSampleRate: 0.1,
  integrations: [Sentry.mobileReplayIntegration({ maskAllText: false, maskAllImages: true })],
});

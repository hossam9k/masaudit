import { logger } from './logger';

export function submit(password: string, token: string) {
  logger.info('password length', password.length);
  logger.info('Password reset sent');
  logger.debug('token', token);
}

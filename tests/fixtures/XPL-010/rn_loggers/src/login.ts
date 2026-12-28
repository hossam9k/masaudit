import { logger } from './logger';

export function submit(password: string, cardNumber: string) {
  logger.info('password', password);
  logger.debug(`card number: ${cardNumber}`);
}

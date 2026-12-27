import AsyncStorage from '@react-native-async-storage/async-storage';
import RNFS from 'react-native-fs';
import Realm from 'realm';

export const SavedCard = {
  name: 'SavedCard',
  properties: { last4: 'string', cvv: 'string' },
};

export async function keep(code: string, pinBlock: string) {
  await AsyncStorage.setItem('card_cvc', code);
  await RNFS.writeFile(`${RNFS.DocumentDirectoryPath}/pending.txt`, pinBlock);
}

export const schema = 'CREATE TABLE IF NOT EXISTS cards (id INTEGER, cvv2 TEXT)';

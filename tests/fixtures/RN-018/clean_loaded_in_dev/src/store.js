const debug = __DEV__ && !process.env.JEST_WORKER_ID;
const tron = debug ? require('../ReactotronConfig').default : null;
export const enhance = (all) => {
  if (__DEV__) {
    return require('./devSetup').enhancers(all);
  }
  return all;
};

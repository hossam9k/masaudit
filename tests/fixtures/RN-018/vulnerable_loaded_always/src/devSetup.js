import Reactotron from '../ReactotronConfig';
export const enhancers = (all) => [...all, Reactotron.createEnhancer()];

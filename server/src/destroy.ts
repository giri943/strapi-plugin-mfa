import type { Strapi } from './types';

export default ({ strapi }: { strapi: Strapi }) => {
  const timer = strapi.plugin('mfa')?.purgeTimer;
  if (timer) clearInterval(timer);
};

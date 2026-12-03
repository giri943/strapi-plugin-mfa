import { SUPER_ADMIN_CODE } from '../constants';
import { sendError } from '../middlewares/token';
import type { KoaContext, Strapi } from '../types';

export default ({ strapi }: { strapi: Strapi }) => {
  const service = (name: string) => strapi.plugin('mfa').service(name);

  return {
    async getSettings(ctx: KoaContext) {
      const roles = await strapi.db.query('admin::role').findMany({ orderBy: { id: 'asc' } });
      ctx.body = {
        data: {
          settings: await service('settings').get(),
          roles: roles.map((role: { id: number; name: string; code: string }) => ({
            id: role.id,
            name: role.name,
            code: role.code,
          })),
          emailConfigured: Boolean(strapi.plugin('email')),
          keySource: service('crypto').keySource(),
          enabled: strapi.config.get('plugin::mfa.enabled', true),
        },
      };
    },

    async updateSettings(ctx: KoaContext) {
      const result = await service('settings').set(ctx.request.body ?? {});
      if (!result.ok) return sendError(ctx, 400, 'MFA_BAD_SETTINGS', result.message);
      service('state').clear();
      strapi.log.info(`[mfa] Admin user ${ctx.state.user.id} changed MFA settings`);
      ctx.body = { data: result.value };
    },

    async listUsers(ctx: KoaContext) {
      ctx.body = { data: await service('users').list(ctx.state.user.id) };
    },

    async resetUser(ctx: KoaContext) {
      const userId = Number(ctx.params.id);
      if (!Number.isInteger(userId) || userId <= 0) {
        return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Invalid user id');
      }
      if (userId === ctx.state.user.id) {
        return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Manage your own MFA from your account page');
      }

      const findWithRoles = (id: number) =>
        strapi.db.query('admin::user').findOne({ where: { id }, populate: ['roles'] });
      const isSuperAdmin = (user: { roles?: Array<{ code: string }> } | null) =>
        Boolean(user?.roles?.some((role) => role.code === SUPER_ADMIN_CODE));
      const [target, actor] = await Promise.all([findWithRoles(userId), findWithRoles(ctx.state.user.id)]);
      if (!target) return sendError(ctx, 404, 'MFA_NOT_FOUND', 'User not found');
      // Only a super admin may weaken another super admin's sign-in.
      if (isSuperAdmin(target) && !isSuperAdmin(actor)) {
        return sendError(ctx, 403, 'MFA_FORBIDDEN', 'Only a super admin can reset a super admin');
      }

      await service('factors').resetUser(userId, ctx.state.user.id);
      ctx.body = { data: { reset: true } };
    },
  };
};

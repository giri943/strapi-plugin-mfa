import { SUPER_ADMIN_CODE } from '../constants';
import { bearerToken, sendError } from '../middlewares/token';
import type { Failure } from '../services/factors';
import type { KoaContext, Settings, Strapi } from '../types';

type WithRoles = { roles?: Array<{ code: string }> } | null;
const isSuperAdmin = (user: WithRoles) => Boolean(user?.roles?.some((role) => role.code === SUPER_ADMIN_CODE));

export default ({ strapi }: { strapi: Strapi }) => {
  const service = (name: string) => strapi.plugin('mfa').service(name);
  const findWithRoles = (id: number) => strapi.db.query('admin::user').findOne({ where: { id }, populate: ['roles'] });
  const actor = (ctx: KoaContext) => findWithRoles(ctx.state.user.id);

  const refuse = (ctx: KoaContext, failure: Failure) =>
    sendError(ctx, failure.status, failure.code, failure.message, failure.details);

  // Returns true after answering, so handlers can stop.
  const needsFreshCode = async (ctx: KoaContext): Promise<boolean> => {
    const failure = await service('factors').requireFreshCode(bearerToken(ctx) as string, ctx.state.user.id);
    if (failure) refuse(ctx, failure);
    return Boolean(failure);
  };

  // Validates the :id param and loads the target admin with roles.
  const target = async (ctx: KoaContext) => {
    const userId = Number(ctx.params.id);
    if (!Number.isInteger(userId) || userId <= 0) {
      sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Invalid user id');
      return null;
    }
    const [user, me] = await Promise.all([findWithRoles(userId), actor(ctx)]);
    if (!user) {
      sendError(ctx, 404, 'MFA_NOT_FOUND', 'User not found');
      return null;
    }
    return { user, me };
  };

  return {
    async getSettings(ctx: KoaContext) {
      const [roles, me] = await Promise.all([
        strapi.db.query('admin::role').findMany({ orderBy: { id: 'asc' } }),
        actor(ctx),
      ]);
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
          isSuperAdmin: isSuperAdmin(me),
        },
      };
    },

    async updateSettings(ctx: KoaContext) {
      const body = ctx.request.body ?? {};
      const current: Settings = await service('settings').get();
      // The master switch covers super admins too, so only they may flip it.
      if (typeof body.active === 'boolean' && body.active !== current.active && !isSuperAdmin(await actor(ctx))) {
        return sendError(ctx, 403, 'MFA_FORBIDDEN', 'Only a super admin can turn two-step verification on or off');
      }
      if (await needsFreshCode(ctx)) return;

      const result = await service('settings').set(body);
      if (!result.ok) return sendError(ctx, 400, 'MFA_BAD_SETTINGS', result.message);
      service('state').clear();
      const { active, enforcement, allowSelfEnroll, allowEmail, reverifyAfterDays } = result.value;
      strapi.log.warn(
        `[mfa] Admin user ${ctx.state.user.id} changed MFA settings: active=${active} enforcement=${enforcement} selfEnroll=${allowSelfEnroll} email=${allowEmail} reverifyDays=${reverifyAfterDays}`
      );
      ctx.body = { data: result.value };
    },

    async listUsers(ctx: KoaContext) {
      ctx.body = { data: await service('users').list(ctx.state.user.id) };
    },

    async setUserRequired(ctx: KoaContext) {
      const required = ctx.request.body?.required;
      if (typeof required !== 'boolean') return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Send required: true or false');
      const found = await target(ctx);
      if (!found) return;
      // Only a super admin may change how another super admin signs in.
      if (isSuperAdmin(found.user) && !isSuperAdmin(found.me)) {
        return sendError(ctx, 403, 'MFA_FORBIDDEN', 'Only a super admin can change this for a super admin');
      }
      if (await needsFreshCode(ctx)) return;

      await service('settings').setUserRequired(found.user.id, required);
      service('state').clear();
      strapi.log.warn(
        `[mfa] Admin user ${ctx.state.user.id} turned two-step verification ${required ? 'on' : 'off'} for admin user ${found.user.id}`
      );
      ctx.body = { data: { id: found.user.id, required } };
    },

    async resetUser(ctx: KoaContext) {
      if (Number(ctx.params.id) === ctx.state.user.id) {
        return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Manage your own MFA from your account page');
      }
      const found = await target(ctx);
      if (!found) return;
      // Only a super admin may weaken another super admin's sign-in.
      if (isSuperAdmin(found.user) && !isSuperAdmin(found.me)) {
        return sendError(ctx, 403, 'MFA_FORBIDDEN', 'Only a super admin can reset a super admin');
      }
      if (await needsFreshCode(ctx)) return;

      await service('factors').resetUser(found.user.id, ctx.state.user.id);
      ctx.body = { data: { reset: true } };
    },
  };
};

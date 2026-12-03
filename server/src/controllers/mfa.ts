import { challengeMethods, enrollMethods, isRequired } from '../core/decide';
import { remainingRecoveryCodes } from '../core/recovery';
import { adminBasePath } from '../middlewares/pages';
import { bearerToken, sendError } from '../middlewares/token';
import type { Failure } from '../services/factors';
import { maskEmail } from '../services/factors';
import type { AdminUser, KoaContext, Method, Strapi } from '../types';

const METHODS: Method[] = ['totp', 'email', 'recovery'];

export default ({ strapi }: { strapi: Strapi }) => {
  const service = (name: string) => strapi.plugin('mfa').service(name);

  const respond = (ctx: KoaContext, result: { ok: true; data: unknown } | Failure) => {
    if (!result.ok) return sendError(ctx, result.status, result.code, result.message, result.details);
    ctx.body = { data: result.data };
  };

  const codeFrom = (ctx: KoaContext): string | null => {
    const code = ctx.request.body?.code;
    return typeof code === 'string' && code.length > 0 && code.length <= 32 ? code : null;
  };

  const context = (ctx: KoaContext) => ({ token: bearerToken(ctx) as string, user: ctx.state.user as AdminUser });

  return {
    async status(ctx: KoaContext) {
      const { token, user } = context(ctx);
      if (!strapi.config.get('plugin.mfa.enabled', true)) {
        ctx.body = { data: { state: 'verified', disabled: true, adminPath: adminBasePath(strapi) } };
        return;
      }

      const [current, record, settings] = await Promise.all([
        service('state').resolve(token, user.id, user),
        service('records').find(user.id),
        service('settings').get(),
      ]);
      const methods = challengeMethods(record, settings);

      ctx.body = {
        data: {
          state: current.state,
          adminPath: adminBasePath(strapi),
          methods: current.state === 'challenge' ? current.methods : [],
          enrollMethods: current.state === 'enroll' ? current.methods : enrollMethods(settings),
          account: {
            totp: methods.includes('totp'),
            email: methods.includes('email'),
            emailAddress: maskEmail(user.email),
            recoveryCodesLeft: remainingRecoveryCodes(record?.recoveryCodes),
            required: isRequired(user, settings),
            allowEmail: settings.allowEmail,
          },
        },
      };
    },

    async verify(ctx: KoaContext) {
      const { token, user } = context(ctx);
      const method = ctx.request.body?.method;
      const code = codeFrom(ctx);
      if (!METHODS.includes(method) || !code) {
        return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Send a method and a code');
      }
      respond(ctx, await service('factors').verify(token, user, method, code));
    },

    async sendEmail(ctx: KoaContext) {
      const { token, user } = context(ctx);
      const purpose = ctx.request.body?.purpose === 'enroll' ? 'enroll' : 'verify';
      respond(ctx, await service('factors').sendEmailCode(token, user, purpose));
    },

    async startTotp(ctx: KoaContext) {
      const { token, user } = context(ctx);
      respond(ctx, await service('factors').startTotpEnrollment(token, user));
    },

    async confirmTotp(ctx: KoaContext) {
      const { token, user } = context(ctx);
      const code = codeFrom(ctx);
      if (!code) return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Send a code');
      respond(ctx, await service('factors').confirmTotpEnrollment(token, user, code));
    },

    async confirmEmail(ctx: KoaContext) {
      const { token, user } = context(ctx);
      const code = codeFrom(ctx);
      if (!code) return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Send a code');
      respond(ctx, await service('factors').confirmEmailEnrollment(token, user, code));
    },

    async regenerateRecoveryCodes(ctx: KoaContext) {
      respond(ctx, await service('factors').regenerateRecoveryCodes(ctx.state.user));
    },

    async removeFactor(ctx: KoaContext) {
      const factor = ctx.params.factor;
      if (factor !== 'totp' && factor !== 'email') {
        return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Unknown factor');
      }
      respond(ctx, await service('factors').removeFactor(ctx.state.user, factor));
    },
  };
};

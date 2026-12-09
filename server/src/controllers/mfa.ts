import { challengeMethods, enrollMethods, isRequired, mfaApplies } from '../core/decide';
import { createRateLimiter } from '../core/rate-limit';
import { remainingRecoveryCodes } from '../core/recovery';
import { adminBasePath } from '../middlewares/pages';
import { bearerToken, sendError } from '../middlewares/token';
import type { Failure } from '../services/factors';
import { maskEmail } from '../services/factors';
import type { AdminUser, KoaContext, Method, Strapi } from '../types';

const METHODS: Method[] = ['totp', 'email', 'recovery'];
const LOGGED_FAILURES = new Set(['MFA_INVALID_CODE', 'MFA_LOCKED', 'MFA_KEY_MISMATCH']);

export default ({ strapi }: { strapi: Strapi }) => {
  const service = (name: string) => strapi.plugin('mfa').service(name);
  // Ten code requests a minute per admin is plenty for a person and slows any script.
  const limiter = createRateLimiter({ limit: 10, windowMs: 60_000 });

  const respond = (ctx: KoaContext, result: { ok: true; data: unknown } | Failure) => {
    if (!result.ok) {
      if (LOGGED_FAILURES.has(result.code)) {
        strapi.log.warn(`[mfa] ${result.code} for admin user ${ctx.state.user?.id} from ${ctx.request.ip} on ${ctx.path}`);
      }
      return sendError(ctx, result.status, result.code, result.message, result.details);
    }
    ctx.body = { data: result.data };
  };

  // Returns true after answering 429, so handlers can stop.
  const limited = (ctx: KoaContext): boolean => {
    const { ok, retryAt } = limiter.take(String(ctx.state.user.id));
    if (ok) return false;
    strapi.log.warn(`[mfa] Rate limit hit by admin user ${ctx.state.user.id} from ${ctx.request.ip}`);
    sendError(ctx, 429, 'MFA_RATE_LIMITED', 'Too many attempts. Wait a minute and try again.', {
      retryAt: new Date(retryAt).toISOString(),
    });
    return true;
  };

  const codeFrom = (ctx: KoaContext): string | null => {
    const code = ctx.request.body?.code;
    return typeof code === 'string' && code.length > 0 && code.length <= 32 ? code : null;
  };

  const context = (ctx: KoaContext) => ({ token: bearerToken(ctx) as string, user: ctx.state.user as AdminUser });

  return {
    async status(ctx: KoaContext) {
      const { token, user } = context(ctx);
      if (!strapi.config.get('plugin::mfa.enabled', true)) {
        ctx.body = { data: { state: 'verified', active: false, disabled: true, adminPath: adminBasePath(strapi) } };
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
          active: settings.active,
          adminPath: adminBasePath(strapi),
          methods: current.state === 'challenge' ? current.methods : [],
          enrollMethods: current.state === 'enroll' ? current.methods : enrollMethods(settings),
          account: {
            totp: methods.includes('totp'),
            email: methods.includes('email'),
            emailAddress: maskEmail(user.email),
            recoveryCodesLeft: remainingRecoveryCodes(record?.recoveryCodes),
            required: isRequired(user, settings),
            canSetUp: mfaApplies(user, settings),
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
      if (limited(ctx)) return;
      respond(ctx, await service('factors').verify(token, user, method, code));
    },

    async stepUp(ctx: KoaContext) {
      const { token, user } = context(ctx);
      const method = ctx.request.body?.method;
      const code = codeFrom(ctx);
      if (!METHODS.includes(method) || !code) {
        return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Send a method and a code');
      }
      if (limited(ctx)) return;
      respond(ctx, await service('factors').stepUp(token, user, method, code));
    },

    async sendEmail(ctx: KoaContext) {
      const { token, user } = context(ctx);
      const requested = ctx.request.body?.purpose;
      const purpose = requested === 'enroll' || requested === 'confirm' ? requested : 'verify';
      if (limited(ctx)) return;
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
      if (limited(ctx)) return;
      respond(ctx, await service('factors').confirmTotpEnrollment(token, user, code));
    },

    async confirmEmail(ctx: KoaContext) {
      const { token, user } = context(ctx);
      const code = codeFrom(ctx);
      if (!code) return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Send a code');
      if (limited(ctx)) return;
      respond(ctx, await service('factors').confirmEmailEnrollment(token, user, code));
    },

    async regenerateRecoveryCodes(ctx: KoaContext) {
      const { token, user } = context(ctx);
      respond(ctx, await service('factors').regenerateRecoveryCodes(token, user));
    },

    async removeFactor(ctx: KoaContext) {
      const factor = ctx.params.factor;
      if (factor !== 'totp' && factor !== 'email') {
        return sendError(ctx, 400, 'MFA_BAD_REQUEST', 'Unknown factor');
      }
      const { token, user } = context(ctx);
      respond(ctx, await service('factors').removeFactor(token, user, factor));
    },
  };
};

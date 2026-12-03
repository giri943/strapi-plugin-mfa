import type { AdminUser, Strapi } from '../types';

export class EmailSendError extends Error {}

export default ({ strapi }: { strapi: Strapi }) => ({
  // Throws EmailSendError so callers can tell the user the code never left.
  async sendCode(user: AdminUser, code: string, ttlMinutes: number) {
    const issuer: string = strapi.config.get('plugin::mfa.issuer', 'Strapi');
    const emailPlugin = strapi.plugin('email');
    if (!emailPlugin) throw new EmailSendError('The email plugin is not installed');

    // Keep the code out of the subject so it does not show in notification previews.
    const subject = `Your ${issuer} sign-in code`;
    const text = [
      `Your ${issuer} admin sign-in code is ${code}.`,
      `It expires in ${ttlMinutes} minutes and works once.`,
      '',
      'If you did not try to sign in, change your password now: someone else knows it.',
    ].join('\n');
    const html = `<p>Your ${escapeHtml(issuer)} admin sign-in code is</p>
<p style="font-size:28px;font-weight:700;letter-spacing:6px;font-family:monospace">${code}</p>
<p>It expires in ${ttlMinutes} minutes and works once.</p>
<p>If you did not try to sign in, change your password now: someone else knows it.</p>`;

    try {
      await emailPlugin.service('email').send({ to: user.email, subject, text, html });
    } catch (error) {
      // Some providers (Strapi 4's SES) reject with a string, not an Error.
      const reason = error instanceof Error ? error.message : String(error);
      strapi.log.error(`[mfa] Sending the sign-in code to admin user ${user.id} failed: ${reason}`);
      throw new EmailSendError('The email could not be sent');
    }
  },
});

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

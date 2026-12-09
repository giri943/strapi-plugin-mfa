import { ACTIONS } from '../constants';

const authenticated = { policies: ['admin::isAuthenticatedAdmin'] };
const can = (...actions: string[]) => ({
  policies: ['admin::isAuthenticatedAdmin', { name: 'admin::hasPermissions', config: { actions } }],
});

export default {
  admin: {
    type: 'admin',
    routes: [
      { method: 'GET', path: '/status', handler: 'mfa.status', config: authenticated },
      { method: 'POST', path: '/verify', handler: 'mfa.verify', config: authenticated },
      { method: 'POST', path: '/step-up', handler: 'mfa.stepUp', config: authenticated },
      { method: 'POST', path: '/email/send', handler: 'mfa.sendEmail', config: authenticated },
      { method: 'POST', path: '/enroll/totp/start', handler: 'mfa.startTotp', config: authenticated },
      { method: 'POST', path: '/enroll/totp/confirm', handler: 'mfa.confirmTotp', config: authenticated },
      { method: 'POST', path: '/enroll/email/confirm', handler: 'mfa.confirmEmail', config: authenticated },
      { method: 'POST', path: '/recovery-codes', handler: 'mfa.regenerateRecoveryCodes', config: authenticated },
      { method: 'DELETE', path: '/factors/:factor', handler: 'mfa.removeFactor', config: authenticated },
      { method: 'GET', path: '/settings', handler: 'admin.getSettings', config: can(ACTIONS.settingsRead) },
      { method: 'PUT', path: '/settings', handler: 'admin.updateSettings', config: can(ACTIONS.settingsUpdate) },
      { method: 'GET', path: '/users', handler: 'admin.listUsers', config: can(ACTIONS.settingsRead, 'admin::users.read') },
      { method: 'PUT', path: '/users/:id/required', handler: 'admin.setUserRequired', config: can(ACTIONS.settingsUpdate, 'admin::users.read') },
      { method: 'POST', path: '/users/:id/reset', handler: 'admin.resetUser', config: can(ACTIONS.usersReset, 'admin::users.read') },
    ],
  },
};

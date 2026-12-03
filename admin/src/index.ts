import { pluginId } from './pluginId';
import { installMfaRedirect } from './redirect';

type App = {
  registerPlugin: (plugin: Record<string, unknown>) => void;
  createSettingSection: (section: Record<string, unknown>, links: Array<Record<string, unknown>>) => void;
};

export default {
  register(app: App) {
    app.registerPlugin({ id: pluginId, name: pluginId });
    installMfaRedirect();

    app.createSettingSection(
      { id: pluginId, intlLabel: { id: `${pluginId}.settings.section`, defaultMessage: 'Two-step verification' } },
      [
        {
          id: 'account',
          intlLabel: { id: `${pluginId}.settings.account`, defaultMessage: 'My account' },
          to: `/settings/${pluginId}/account`,
          Component: () => import('./pages/AccountRedirect'),
          permissions: [],
        },
        {
          id: 'policy',
          intlLabel: { id: `${pluginId}.settings.policy`, defaultMessage: 'Policy and users' },
          to: `/settings/${pluginId}/policy`,
          Component: () => import('./pages/SettingsPage'),
          permissions: [{ action: 'plugin::mfa.settings.read', subject: null }],
        },
      ]
    );
  },

  bootstrap() {},

  async registerTrads({ locales }: { locales: string[] }) {
    return locales.map((locale) => ({ data: {}, locale }));
  },
};

import { useCallback, useEffect, useState, type ChangeEvent } from 'react';
import {
  Alert,
  Badge,
  Box,
  Button,
  Dialog,
  Field,
  Flex,
  Grid,
  Loader,
  Main,
  MultiSelect,
  MultiSelectOption,
  NumberInput,
  SingleSelect,
  SingleSelectOption,
  Table,
  Tbody,
  Td,
  Th,
  Thead,
  Toggle,
  Tr,
  Typography,
} from '@strapi/design-system';
import { Check } from '@strapi/icons';
import { Layouts, useFetchClient, useNotification, useRBAC } from '@strapi/strapi/admin';

// Uses only components and props that exist from Strapi 5.0.0 (Design System 2.0.0-rc.11).

type Enforcement = 'optional' | 'all' | 'roles';
type Settings = { enforcement: Enforcement; roleIds: number[]; allowEmail: boolean; reverifyAfterDays: number };
type Role = { id: number; name: string; code: string };
type UserRow = {
  id: number;
  isSelf: boolean;
  name: string;
  email: string;
  isActive: boolean;
  roles: Array<{ id: number; name: string }>;
  totp: boolean;
  email2fa: boolean;
  recoveryCodesLeft: number;
  required: boolean;
  locked: boolean;
  lastVerifiedAt: string | null;
};
type SettingsResponse = {
  settings: Settings;
  roles: Role[];
  emailConfigured: boolean;
  keySource: 'encryptionKey' | 'adminJwtSecret' | null;
  enabled: boolean;
};

const PERMISSIONS = {
  read: [{ action: 'plugin::mfa.settings.read', subject: null }],
  update: [{ action: 'plugin::mfa.settings.update', subject: null }],
  reset: [{ action: 'plugin::mfa.users.reset', subject: null }],
};

const errorText = (error: unknown) =>
  (error as { response?: { data?: { error?: { message?: string } } } })?.response?.data?.error?.message ??
  'Something went wrong';

const accountUrl = () => `${location.pathname.split('/settings/')[0]}/mfa/account`;

export default function SettingsPage() {
  const { get, put, post } = useFetchClient();
  const { toggleNotification } = useNotification();
  const { allowedActions } = useRBAC(PERMISSIONS);
  const canUpdate = Boolean(allowedActions.canUpdate);
  const canReset = Boolean(allowedActions.canReset);

  const [meta, setMeta] = useState<SettingsResponse | null>(null);
  const [form, setForm] = useState<Settings | null>(null);
  const [users, setUsers] = useState<UserRow[] | null>(null);
  const [saving, setSaving] = useState(false);
  const [resetTarget, setResetTarget] = useState<UserRow | null>(null);

  const load = useCallback(async () => {
    // The user list also needs admin::users.read; without it the page shows the policy only.
    const [{ data: settings }, list] = await Promise.all([
      get<{ data: SettingsResponse }>('/mfa/settings'),
      get<{ data: UserRow[] }>('/mfa/users').then(
        ({ data }) => data.data,
        () => null
      ),
    ]);
    setMeta(settings.data);
    setForm(settings.data.settings);
    setUsers(list);
  }, [get]);

  useEffect(() => {
    load().catch((error) => toggleNotification({ type: 'danger', message: errorText(error) }));
  }, [load, toggleNotification]);

  if (!meta || !form) {
    return (
      <Main>
        <Flex justifyContent="center" padding={8}>
          <Loader>Loading two-step verification settings…</Loader>
        </Flex>
      </Main>
    );
  }

  const update = (patch: Partial<Settings>) => setForm({ ...form, ...patch });

  const save = async () => {
    setSaving(true);
    try {
      await put('/mfa/settings', form);
      await load();
      toggleNotification({ type: 'success', message: 'Two-step verification settings saved' });
    } catch (error) {
      toggleNotification({ type: 'danger', message: errorText(error) });
    } finally {
      setSaving(false);
    }
  };

  const reset = async () => {
    if (!resetTarget) return;
    try {
      await post(`/mfa/users/${resetTarget.id}/reset`, {});
      toggleNotification({ type: 'success', message: `Two-step verification reset for ${resetTarget.email}` });
      setResetTarget(null);
      await load();
    } catch (error) {
      toggleNotification({ type: 'danger', message: errorText(error) });
    }
  };

  return (
    <Main>
      <Layouts.Header
        title="Two-step verification"
        subtitle="Ask admins for a code from an authenticator app (or email) after their password."
        primaryAction={
          canUpdate ? (
            <Button startIcon={<Check />} onClick={save} loading={saving}>
              Save
            </Button>
          ) : null
        }
      />
      <Layouts.Content>
        <Flex direction="column" alignItems="stretch" gap={6}>
          {!meta.enabled && (
            <Alert variant="danger" title="Turned off" closeLabel="Close">
              The plugin is disabled in config/plugins, so nobody is asked for a code.
            </Alert>
          )}
          {meta.keySource === 'adminJwtSecret' && (
            <Alert variant="default" title="Encryption key" closeLabel="Close">
              Secrets are encrypted with ADMIN_JWT_SECRET. Set MFA_ENCRYPTION_KEY so rotating the JWT secret does not
              break existing setups.
            </Alert>
          )}
          {form.allowEmail && !meta.emailConfigured && (
            <Alert variant="danger" title="Email is not configured" closeLabel="Close">
              Email codes need the email plugin with a working provider.
            </Alert>
          )}

          <Box background="neutral0" hasRadius shadow="filterShadow" padding={6}>
            <Flex direction="column" alignItems="stretch" gap={4}>
              <Typography variant="delta" tag="h2">
                Policy
              </Typography>
              <Grid.Root gap={6}>
                <Grid.Item col={6} s={12} direction="column" alignItems="stretch">
                  <Field.Root name="enforcement">
                    <Field.Label>Who must use two-step verification</Field.Label>
                    <SingleSelect
                      value={form.enforcement}
                      onChange={(value: string | number) => update({ enforcement: value as Enforcement })}
                      disabled={!canUpdate}
                    >
                      <SingleSelectOption value="optional">Optional: each admin decides</SingleSelectOption>
                      <SingleSelectOption value="all">Everyone</SingleSelectOption>
                      <SingleSelectOption value="roles">Admins with selected roles</SingleSelectOption>
                    </SingleSelect>
                  </Field.Root>
                </Grid.Item>
                <Grid.Item col={6} s={12} direction="column" alignItems="stretch">
                  {form.enforcement === 'roles' && (
                    <Field.Root name="roleIds">
                      <Field.Label>Required for these roles</Field.Label>
                      <MultiSelect
                        value={form.roleIds.map(String)}
                        onChange={(values: string[]) => update({ roleIds: values.map(Number) })}
                        disabled={!canUpdate}
                        withTags
                      >
                        {meta.roles.map((role) => (
                          <MultiSelectOption key={role.id} value={String(role.id)}>
                            {role.name}
                          </MultiSelectOption>
                        ))}
                      </MultiSelect>
                    </Field.Root>
                  )}
                </Grid.Item>
                <Grid.Item col={6} s={12} direction="column" alignItems="stretch">
                  <Field.Root
                    name="allowEmail"
                    hint="Email is weaker than an app. Turning it off stops new email setups; admins who only use email keep it."
                  >
                    <Field.Label>Allow email codes</Field.Label>
                    <Toggle
                      onLabel="On"
                      offLabel="Off"
                      checked={form.allowEmail}
                      onChange={(event: ChangeEvent<HTMLInputElement>) =>
                        update({ allowEmail: event.target.checked })
                      }
                      disabled={!canUpdate}
                    />
                    <Field.Hint />
                  </Field.Root>
                </Grid.Item>
                <Grid.Item col={6} s={12} direction="column" alignItems="stretch">
                  <Field.Root name="reverifyAfterDays" hint="0 means once per sign-in session.">
                    <Field.Label>Ask again after (days)</Field.Label>
                    <NumberInput
                      value={form.reverifyAfterDays}
                      onValueChange={(value: number | undefined) =>
                        update({ reverifyAfterDays: Math.max(0, Math.round(value ?? 0)) })
                      }
                      disabled={!canUpdate}
                    />
                    <Field.Hint />
                  </Field.Root>
                </Grid.Item>
              </Grid.Root>
            </Flex>
          </Box>

          {users && (
            <Box background="neutral0" hasRadius shadow="filterShadow" padding={6}>
              <Flex direction="column" alignItems="stretch" gap={4}>
                <Typography variant="delta" tag="h2">
                  Admin users
                </Typography>
                <Table colCount={6} rowCount={users.length + 1}>
                  <Thead>
                    <Tr>
                      {['User', 'Roles', 'Methods', 'Recovery codes', 'Last verified', 'Action'].map((label) => (
                        <Th key={label}>
                          <Typography variant="sigma">{label}</Typography>
                        </Th>
                      ))}
                    </Tr>
                  </Thead>
                  <Tbody>
                    {users.map((user) => {
                      const enrolled = user.totp || user.email2fa;
                      return (
                        <Tr key={user.id}>
                          <Td>
                            <Flex direction="column" alignItems="start">
                              <Typography fontWeight="bold">{user.name}</Typography>
                              <Typography variant="pi" textColor="neutral600">
                                {user.email}
                              </Typography>
                            </Flex>
                          </Td>
                          <Td>
                            <Typography>{user.roles.map((role) => role.name).join(', ')}</Typography>
                          </Td>
                          <Td>
                            <Flex gap={1} wrap="wrap">
                              {user.totp && <Badge active>App</Badge>}
                              {user.email2fa && <Badge active>Email</Badge>}
                              {!enrolled && <Badge>{user.required ? 'Setup required' : 'Not set up'}</Badge>}
                              {user.locked && <Badge>Locked</Badge>}
                            </Flex>
                          </Td>
                          <Td>
                            <Typography>{enrolled ? user.recoveryCodesLeft : '–'}</Typography>
                          </Td>
                          <Td>
                            <Typography>
                              {user.lastVerifiedAt ? new Date(user.lastVerifiedAt).toLocaleString() : '–'}
                            </Typography>
                          </Td>
                          <Td>
                            {user.isSelf && (
                              <Button variant="tertiary" size="S" onClick={() => location.assign(accountUrl())}>
                                Manage
                              </Button>
                            )}
                            {!user.isSelf && canReset && (enrolled || user.locked) && (
                              <Button variant="danger-light" size="S" onClick={() => setResetTarget(user)}>
                                Reset
                              </Button>
                            )}
                          </Td>
                        </Tr>
                      );
                    })}
                  </Tbody>
                </Table>
              </Flex>
            </Box>
          )}
        </Flex>
      </Layouts.Content>

      <Dialog.Root open={Boolean(resetTarget)} onOpenChange={(open: boolean) => !open && setResetTarget(null)}>
        <Dialog.Content>
          <Dialog.Header>Reset two-step verification</Dialog.Header>
          <Dialog.Body>
            <Typography textAlign="center">
              Remove every method and recovery code for {resetTarget?.email}? They are signed out of verified sessions
              and must set up again if your policy requires it.
            </Typography>
          </Dialog.Body>
          <Dialog.Footer>
            <Dialog.Cancel>
              <Button variant="tertiary" fullWidth>
                Cancel
              </Button>
            </Dialog.Cancel>
            <Dialog.Action>
              <Button variant="danger" fullWidth onClick={reset}>
                Reset
              </Button>
            </Dialog.Action>
          </Dialog.Footer>
        </Dialog.Content>
      </Dialog.Root>
    </Main>
  );
}

import { useCallback, useEffect, useState, type ChangeEvent, type KeyboardEvent } from 'react';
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
  Switch,
  Table,
  Tbody,
  Td,
  TextInput,
  Th,
  Thead,
  Toggle,
  Tr,
  Typography,
} from '@strapi/design-system';
import { Check } from '@strapi/icons';
import { Layouts, useFetchClient, useNotification, useRBAC } from '@strapi/strapi/admin';

// Uses only components and props that exist from Strapi 5.0.0 (Design System 2.0.0-rc.11).

type Enforcement = 'users' | 'all' | 'roles';
type Settings = {
  active: boolean;
  enforcement: Enforcement;
  roleIds: number[];
  userIds: number[];
  allowSelfEnroll: boolean;
  allowEmail: boolean;
  reverifyAfterDays: number;
};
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
  requiredBy: 'all' | 'role' | 'user' | null;
  switchedOn: boolean;
  isSuperAdmin: boolean;
  locked: boolean;
  lastVerifiedAt: string | null;
};
type SettingsResponse = {
  settings: Settings;
  roles: Role[];
  emailConfigured: boolean;
  keySource: 'encryptionKey' | 'adminJwtSecret' | null;
  enabled: boolean;
  isSuperAdmin: boolean;
};
type Method = 'totp' | 'email' | 'recovery';
type StepUp = { methods: Method[]; retry: () => Promise<void> };
type Confirm = { title: string; body: string; action: string; run: () => Promise<void> };

const PERMISSIONS = {
  read: [{ action: 'plugin::mfa.settings.read', subject: null }],
  update: [{ action: 'plugin::mfa.settings.update', subject: null }],
  reset: [{ action: 'plugin::mfa.users.reset', subject: null }],
};

const METHOD_LABEL: Record<Method, string> = {
  totp: 'Authenticator app',
  email: 'Email code',
  recovery: 'Recovery code',
};

type ApiError = { response?: { data?: { error?: { message?: string; details?: { code?: string; methods?: Method[] } } } } };
const errorOf = (error: unknown) => (error as ApiError)?.response?.data?.error;
const errorText = (error: unknown) => errorOf(error)?.message ?? 'Something went wrong';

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
  const [busyUser, setBusyUser] = useState<number | null>(null);
  const [confirm, setConfirm] = useState<Confirm | null>(null);
  const [stepUp, setStepUp] = useState<StepUp | null>(null);

  // The user list also needs admin::users.read; without it the page shows the policy only.
  const loadUsers = useCallback(
    () =>
      get<{ data: UserRow[] }>('/mfa/users').then(
        ({ data }) => setUsers(data.data),
        () => setUsers(null)
      ),
    [get]
  );

  const load = useCallback(async () => {
    const [{ data: settings }] = await Promise.all([get<{ data: SettingsResponse }>('/mfa/settings'), loadUsers()]);
    setMeta(settings.data);
    setForm(settings.data.settings);
  }, [get, loadUsers]);

  useEffect(() => {
    load().catch((error) => toggleNotification({ type: 'danger', message: errorText(error) }));
  }, [load, toggleNotification]);

  // Runs an admin action; asks for the admin's own code first when the server wants one.
  const guarded = useCallback(
    async (action: () => Promise<void>) => {
      try {
        await action();
      } catch (error) {
        const details = errorOf(error)?.details;
        if (details?.code === 'MFA_STEP_UP') {
          setStepUp({ methods: details.methods?.length ? details.methods : ['totp'], retry: action });
          return;
        }
        toggleNotification({ type: 'danger', message: errorText(error) });
      }
    },
    [toggleNotification]
  );

  if (!meta || !form) {
    return (
      <Main>
        <Flex justifyContent="center" padding={8}>
          <Loader>Loading two-step verification settings…</Loader>
        </Flex>
      </Main>
    );
  }

  const saved = meta.settings;
  const update = (patch: Partial<Settings>) => setForm({ ...form, ...patch });
  const canSwitch = canUpdate && meta.isSuperAdmin;

  const persist = async () => {
    setSaving(true);
    try {
      await guarded(async () => {
        await put('/mfa/settings', form);
        await load();
        toggleNotification({ type: 'success', message: 'Two-step verification settings saved' });
      });
    } finally {
      setSaving(false);
    }
  };

  const save = () => {
    if (saved.active && !form.active) {
      setConfirm({
        title: 'Turn off two-step verification?',
        body: 'Nobody will be asked for a code, including super admins. Everyone keeps their authenticator and recovery codes for when you turn it back on.',
        action: 'Turn off',
        run: persist,
      });
      return;
    }
    persist();
  };

  const changeRequired = async (user: UserRow, required: boolean) => {
    setBusyUser(user.id);
    try {
      await guarded(async () => {
        await put(`/mfa/users/${user.id}/required`, { required });
        toggleNotification({
          type: 'success',
          message: required
            ? `${user.email} must now use two-step verification`
            : `${user.email} no longer needs two-step verification`,
        });
        await loadUsers();
      });
    } finally {
      setBusyUser(null);
    }
  };

  const toggleRequired = (user: UserRow, required: boolean) => {
    if (required) return changeRequired(user, true);
    setConfirm({
      title: 'Stop requiring two-step verification?',
      body: `${user.email} will sign in with only a password. Their authenticator and recovery codes are kept, so turning it back on does not need a new setup.`,
      action: 'Stop requiring',
      run: () => changeRequired(user, false),
    });
  };

  const reset = (user: UserRow) =>
    setConfirm({
      title: 'Reset two-step verification',
      body: `Remove every method and recovery code for ${user.email}? They are signed out of verified sessions and must set up again if it is required for them.`,
      action: 'Reset',
      run: () =>
        guarded(async () => {
          await post(`/mfa/users/${user.id}/reset`, {});
          toggleNotification({ type: 'success', message: `Two-step verification reset for ${user.email}` });
          await loadUsers();
        }),
    });

  const requiredCell = (user: UserRow) => {
    if (user.requiredBy === 'all') return <Badge active>Everyone</Badge>;
    if (user.requiredBy === 'role') return <Badge active>By role</Badge>;
    const locked = !canUpdate || (user.isSuperAdmin && !meta.isSuperAdmin);
    return (
      <Switch
        aria-label={`Require two-step verification for ${user.email}`}
        checked={user.switchedOn}
        onCheckedChange={(checked: boolean) => toggleRequired(user, checked)}
        disabled={locked || busyUser === user.id}
        onLabel="On"
        offLabel="Off"
        visibleLabels
      />
    );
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
            <Alert variant="danger" title="Disabled in config" closeLabel="Close">
              The plugin is disabled in config/plugins, so nobody is asked for a code whatever is set here.
            </Alert>
          )}
          {meta.enabled && !saved.active && (
            <Alert variant="default" title="Two-step verification is off" closeLabel="Close">
              Admins sign in with only a password. Turn it on below, choose who needs it, and save.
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
                  <Field.Root
                    name="active"
                    hint={
                      meta.isSuperAdmin
                        ? 'Off: nobody is asked for a code. On: the admins chosen below are.'
                        : 'Only a super admin can turn it on or off.'
                    }
                  >
                    <Field.Label>Two-step verification</Field.Label>
                    <Toggle
                      onLabel="On"
                      offLabel="Off"
                      checked={form.active}
                      onChange={(event: ChangeEvent<HTMLInputElement>) => update({ active: event.target.checked })}
                      disabled={!canSwitch}
                    />
                    <Field.Hint />
                  </Field.Root>
                </Grid.Item>
                <Grid.Item col={6} s={12} direction="column" alignItems="stretch" />
                <Grid.Item col={6} s={12} direction="column" alignItems="stretch">
                  <Field.Root name="enforcement">
                    <Field.Label>Who must use two-step verification</Field.Label>
                    <SingleSelect
                      value={form.enforcement}
                      onChange={(value: string | number) => update({ enforcement: value as Enforcement })}
                      disabled={!canUpdate}
                    >
                      <SingleSelectOption value="users">Admins switched on in the list below</SingleSelectOption>
                      <SingleSelectOption value="all">Everyone</SingleSelectOption>
                      <SingleSelectOption value="roles">Admins with selected roles, plus the list below</SingleSelectOption>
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
                    name="allowSelfEnroll"
                    hint="Lets admins who are not required set it up under My account. Once they do, they are asked for a code."
                  >
                    <Field.Label>Others may turn it on for themselves</Field.Label>
                    <Toggle
                      onLabel="On"
                      offLabel="Off"
                      checked={form.allowSelfEnroll}
                      onChange={(event: ChangeEvent<HTMLInputElement>) =>
                        update({ allowSelfEnroll: event.target.checked })
                      }
                      disabled={!canUpdate}
                    />
                    <Field.Hint />
                  </Field.Root>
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
                <Flex direction="column" alignItems="start" gap={1}>
                  <Typography variant="delta" tag="h2">
                    Admin users
                  </Typography>
                  <Typography variant="pi" textColor="neutral600">
                    {saved.active
                      ? 'Switch an admin on to require a code from them. It applies from their next click; anyone not set up is asked to do so first.'
                      : 'You can choose admins now. Nobody is asked for a code until two-step verification is turned on.'}
                  </Typography>
                </Flex>
                <Table colCount={7} rowCount={users.length + 1}>
                  <Thead>
                    <Tr>
                      {['User', 'Roles', 'Required', 'Methods', 'Recovery codes', 'Last verified', 'Action'].map((label) => (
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
                          <Td>{requiredCell(user)}</Td>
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
                              <Button variant="danger-light" size="S" onClick={() => reset(user)}>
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

      <Dialog.Root open={Boolean(confirm)} onOpenChange={(open: boolean) => !open && setConfirm(null)}>
        <Dialog.Content>
          <Dialog.Header>{confirm?.title}</Dialog.Header>
          <Dialog.Body>
            <Typography textAlign="center">{confirm?.body}</Typography>
          </Dialog.Body>
          <Dialog.Footer>
            <Dialog.Cancel>
              <Button variant="tertiary" fullWidth>
                Cancel
              </Button>
            </Dialog.Cancel>
            <Dialog.Action>
              <Button
                variant="danger"
                fullWidth
                onClick={() => {
                  const run = confirm?.run;
                  setConfirm(null);
                  run?.();
                }}
              >
                {confirm?.action}
              </Button>
            </Dialog.Action>
          </Dialog.Footer>
        </Dialog.Content>
      </Dialog.Root>

      {stepUp && (
        <StepUpDialog
          methods={stepUp.methods}
          onCancel={() => setStepUp(null)}
          onConfirmed={() => {
            const retry = stepUp.retry;
            setStepUp(null);
            guarded(retry);
          }}
        />
      )}
    </Main>
  );
}

// Asks for the admin's own code before a change to how others sign in.
function StepUpDialog({
  methods,
  onCancel,
  onConfirmed,
}: {
  methods: Method[];
  onCancel: () => void;
  onConfirmed: () => void;
}) {
  const { post } = useFetchClient();
  const [method, setMethod] = useState<Method>(methods[0]);
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [working, setWorking] = useState(false);

  const sendEmail = async () => {
    setError(null);
    try {
      const { data } = await post<{ data: { sentTo: string } }>('/mfa/email/send', { purpose: 'confirm' });
      setNote(`Code sent to ${data.data.sentTo}.`);
    } catch (failure) {
      setError(errorText(failure));
    }
  };

  const submit = async () => {
    setWorking(true);
    setError(null);
    try {
      await post('/mfa/step-up', { method, code: code.trim() });
      onConfirmed();
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setWorking(false);
    }
  };

  return (
    <Dialog.Root open onOpenChange={(open: boolean) => !open && onCancel()}>
      <Dialog.Content>
        <Dialog.Header>Confirm it is you</Dialog.Header>
        <Dialog.Body>
          <Flex direction="column" alignItems="stretch" gap={4} width="100%">
            <Typography>
              This changes how admins sign in, so enter a code from your own two-step verification first.
            </Typography>
            {methods.length > 1 && (
              <Field.Root name="stepUpMethod">
                <Field.Label>Method</Field.Label>
                <SingleSelect
                  value={method}
                  onChange={(value: string | number) => {
                    setMethod(value as Method);
                    setCode('');
                    setNote(null);
                  }}
                >
                  {methods.map((m) => (
                    <SingleSelectOption key={m} value={m}>
                      {METHOD_LABEL[m]}
                    </SingleSelectOption>
                  ))}
                </SingleSelect>
              </Field.Root>
            )}
            {method === 'email' && (
              <Button variant="secondary" onClick={sendEmail}>
                Email me a code
              </Button>
            )}
            {note && <Typography textColor="neutral600">{note}</Typography>}
            <Field.Root name="stepUpCode" error={error ?? undefined}>
              <Field.Label>{METHOD_LABEL[method]}</Field.Label>
              <TextInput
                value={code}
                autoComplete="one-time-code"
                inputMode={method === 'recovery' ? 'text' : 'numeric'}
                onChange={(event: ChangeEvent<HTMLInputElement>) => setCode(event.target.value)}
                onKeyDown={(event: KeyboardEvent<HTMLInputElement>) => {
                  if (event.key === 'Enter' && code.trim()) submit();
                }}
              />
              <Field.Error />
            </Field.Root>
          </Flex>
        </Dialog.Body>
        <Dialog.Footer>
          <Dialog.Cancel>
            <Button variant="tertiary" fullWidth>
              Cancel
            </Button>
          </Dialog.Cancel>
          <Button fullWidth onClick={submit} loading={working} disabled={!code.trim()}>
            Confirm
          </Button>
        </Dialog.Footer>
      </Dialog.Content>
    </Dialog.Root>
  );
}

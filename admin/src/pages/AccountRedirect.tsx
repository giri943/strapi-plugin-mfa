import { useEffect } from 'react';
import { Box, Loader } from '@strapi/design-system';

// Account management lives on the standalone MFA page, shared with every Strapi version.
export default function AccountRedirect() {
  useEffect(() => {
    const base = location.pathname.split('/settings/')[0];
    location.assign(`${base}/mfa/account`);
  }, []);

  return (
    <Box padding={8}>
      <Loader>Opening two-step verification…</Loader>
    </Box>
  );
}

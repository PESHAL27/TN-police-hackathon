import { useEffect, useState } from 'react';
import { cyberPatrolApi } from './apiClient';

export function useBackendStatus() {
  const [status, setStatus] = useState({
    loading: true,
    connected: false,
    databaseConnected: false,
    error: null,
  });

  useEffect(() => {
    let active = true;
    cyberPatrolApi
      .getHealth()
      .then((res) => {
        if (!active) return;
        setStatus({
          loading: false,
          connected: res?.status === 'ok',
          databaseConnected: Boolean(res?.database_connected),
          error: null,
        });
      })
      .catch((err) => {
        if (!active) return;
        setStatus({
          loading: false,
          connected: false,
          databaseConnected: false,
          error: err?.message || 'Backend offline',
        });
      });

    return () => {
      active = false;
    };
  }, []);

  return status;
}

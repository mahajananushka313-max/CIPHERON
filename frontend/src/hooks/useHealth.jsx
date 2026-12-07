import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { cipheronApi } from "@/services/api";

const BackendContext = createContext({
  health: null,
  connected: false,
  checking: true,
  latencyMs: null,
  autoRefreshSec: 0,
  setAutoRefreshSec: () => {},
  recheckHealth: () => {},
});

export function DataModeProvider({ children }) {
  const [health, setHealth] = useState(null);
  const [connected, setConnected] = useState(false);
  const [checking, setChecking] = useState(true);
  const [latencyMs, setLatencyMs] = useState(null);
  const [autoRefreshSec, setAutoRefreshSec] = useState(0);

  const recheckHealth = useCallback(async () => {
    const t0 = performance.now();
    try {
      const res = await cipheronApi.getHealth();
      setHealth(res);
      setConnected(true);
      setLatencyMs(Math.round(performance.now() - t0));
    } catch {
      setHealth(null);
      setConnected(false);
      setLatencyMs(null);
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    recheckHealth();
    const timer = window.setInterval(recheckHealth, 12000);
    return () => window.clearInterval(timer);
  }, [recheckHealth]);

  return (
    <BackendContext.Provider
      value={{
        health,
        connected,
        checking,
        latencyMs,
        autoRefreshSec,
        setAutoRefreshSec,
        recheckHealth,
      }}
    >
      {children}
    </BackendContext.Provider>
  );
}

export function useBackendStatus() {
  return useContext(BackendContext);
}

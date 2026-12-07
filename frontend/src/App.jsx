import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { DataModeProvider } from "@/hooks/useHealth";
import { AppShell } from "@/layouts/AppShell";
import { ErrorBoundary } from "@/layouts/ErrorBoundary";
import { ApiPlaygroundPage } from "@/pages/ApiPlaygroundPage";
import { BenchmarksPage } from "@/pages/BenchmarksPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { LogsPage } from "@/pages/LogsPage";
import { LiveDemoPage } from "@/pages/LiveDemoPage";
import { RedTeamArenaPage } from "@/pages/RedTeamArenaPage";
import { ScannerPage } from "@/pages/ScannerPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { ThreatIntelPage } from "@/pages/ThreatIntelPage";

export function App() {
  return (
    <ErrorBoundary>
      <DataModeProvider>
        <BrowserRouter>
          <AppShell>
            <Routes>
              <Route path="/" element={<DashboardPage />} />
              <Route path="/live-demo" element={<LiveDemoPage />} />
              <Route path="/scanner" element={<ScannerPage />} />
              <Route path="/threat-intel" element={<ThreatIntelPage />} />
              <Route path="/red-team" element={<RedTeamArenaPage />} />
              <Route path="/benchmarks" element={<BenchmarksPage />} />
              <Route path="/logs" element={<LogsPage />} />
              <Route path="/api-playground" element={<ApiPlaygroundPage />} />
              <Route path="/settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </AppShell>
        </BrowserRouter>
      </DataModeProvider>
    </ErrorBoundary>
  );
}

export default App;

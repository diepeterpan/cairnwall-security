import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AuthProvider, useAuth } from './context/AuthContext';
import { NodeProvider } from './context/NodeContext';
import { ToastProvider } from './context/ToastContext';
import { PendingScanProvider } from './context/PendingScanContext';
import { Layout } from './components/Layout';
import { AddRemoteNodeModal } from './components/AddRemoteNodeModal';
import { SetupWizard } from './pages/SetupWizard';
import { Login } from './pages/Login';
import { Overview } from './pages/Overview';
import { Modules } from './pages/Modules';
import { AuditLog } from './pages/AuditLog';
import { Settings } from './pages/Settings';
import { Findings } from './pages/Findings';
import { IDSBans } from './pages/IDSBans';
import { MalwareScans } from './pages/MalwareScans';
import { PortsAudit } from './pages/PortsAudit';
import { Containers } from './pages/Containers';
import { SchedulesRuns } from './pages/SchedulesRuns';
import { Alerts } from './pages/Alerts';
import { Hardening } from './pages/Hardening';

const queryClient = new QueryClient();

function AppRoutes() {
  const { user, setup, loading } = useAuth();

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-stone-50 dark:bg-stone-950 text-sm text-stone-500">
        Loading Cairnwall...
      </div>
    );
  }

  if (setup?.needs_admin) {
    return <SetupWizard />;
  }

  if (!user) {
    return <Login />;
  }

  if (!setup?.agent_paired) {
    return <SetupWizard />;
  }

  return (
    <>
      <AddRemoteNodeModal />
      <Routes>
        <Route element={<Layout />}>
          <Route path="/" element={<Overview />} />
          <Route path="/risks" element={<Findings />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/ids" element={<IDSBans />} />
          <Route path="/malware" element={<MalwareScans />} />
          <Route path="/hardening" element={<Hardening />} />
          <Route path="/ports" element={<PortsAudit />} />
          <Route path="/containers" element={<Containers />} />
          <Route path="/schedules" element={<SchedulesRuns />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/modules" element={<Modules />} />
          <Route path="/audit" element={<AuditLog />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <AuthProvider>
          <NodeProvider>
            <PendingScanProvider>
              <BrowserRouter>
                <AppRoutes />
              </BrowserRouter>
            </PendingScanProvider>
          </NodeProvider>
        </AuthProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}

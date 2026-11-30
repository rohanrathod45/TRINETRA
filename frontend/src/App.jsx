import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext.jsx';
import ProtectedRoute from './components/common/ProtectedRoute.jsx';
import DashboardLayout from './components/layout/DashboardLayout.jsx';
import LoginPage from './pages/LoginPage.jsx';
import RegisterPage from './pages/RegisterPage.jsx';
import DashboardPage from './pages/DashboardPage.jsx';
import WebsiteIntelPage from './pages/WebsiteIntelPage.jsx';
import ThreatIntelPage from './pages/ThreatIntelPage.jsx';
import IocExplorerPage from './pages/IocExplorerPage.jsx';
import NetworkAnalysisPage from './pages/NetworkAnalysisPage.jsx';
import ThreatCorrelationPage from './pages/ThreatCorrelationPage.jsx';
import ThreatGraphPage from './pages/ThreatGraphPage.jsx';
import AlertsPage from './pages/AlertsPage.jsx';
import PredictionsPage from './pages/PredictionsPage.jsx';
import ReportsPage from './pages/ReportsPage.jsx';
import SettingsPage from './pages/SettingsPage.jsx';

function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public Auth Pages */}
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          {/* Protected Cybersecurity Workspace */}
          <Route element={<ProtectedRoute />}>
            <Route element={<DashboardLayout />}>
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/website-intelligence" element={<WebsiteIntelPage />} />
              <Route path="/threat-intelligence" element={<ThreatIntelPage />} />
              <Route path="/ioc-explorer" element={<IocExplorerPage />} />
              <Route path="/network-analysis" element={<NetworkAnalysisPage />} />
              <Route path="/threat-correlation" element={<ThreatCorrelationPage />} />
              <Route path="/threat-graph" element={<ThreatGraphPage />} />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/predictions" element={<PredictionsPage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/settings" element={<SettingsPage />} />
            </Route>
          </Route>

          {/* Default Redirects */}
          <Route path="/" element={<Navigate to="/dashboard" replace />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;

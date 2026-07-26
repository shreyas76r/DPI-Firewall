import { BrowserRouter as Router, Routes, Route, Navigate } from "react-router-dom";
import { DashboardLayout } from "./components/layout/DashboardLayout";
import { DashboardPage } from "./pages/DashboardPage";
import { RulesPage } from "./pages/RulesPage";
import { TrafficPage } from "./pages/TrafficPage";

// Temporary empty pages
const LogsPage = () => <div className="p-6 bg-card rounded-lg border shadow-sm">Logs content coming soon</div>;
const StatisticsPage = () => <div className="p-6 bg-card rounded-lg border shadow-sm">Statistics content coming soon</div>;
const AlertsPage = () => <div className="p-6 bg-card rounded-lg border shadow-sm">Alerts content coming soon</div>;
const SettingsPage = () => <div className="p-6 bg-card rounded-lg border shadow-sm">Settings content coming soon</div>;

function App() {
  return (
    <Router>
      <Routes>
        <Route element={<DashboardLayout />}>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/traffic" element={<TrafficPage />} />
          <Route path="/rules" element={<RulesPage />} />
          <Route path="/logs" element={<LogsPage />} />
          <Route path="/statistics" element={<StatisticsPage />} />
          <Route path="/alerts" element={<AlertsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </Router>
  );
}

export default App;

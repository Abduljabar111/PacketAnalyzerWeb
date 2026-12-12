import Dashboard from "./pages/Dashboard";
import { LocaleProvider } from "./i18n";

export default function App() {
  return (
    <LocaleProvider>
      <Dashboard />
    </LocaleProvider>
  );
}

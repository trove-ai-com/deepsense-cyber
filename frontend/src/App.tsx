import { useEffect, useState } from "react";
import { Link, Navigate, Route, Routes, useLocation } from "react-router-dom";
import Reasoning from "./reasoning_agent/Reasoning";
import Fleet from "./reasoning_agent/Fleet";
// The console header is an --ds-ink surface, so it takes the reversed mark
// (DESIGN_SYSTEM.md §2.6) at 34 px — the bare-reversed variant per the §2.3
// size rule (the guides variant only reads above 96 px).
import markBareReversed from "./assets/brand/mark-bare-reversed.svg";
import troveLogo from "./assets/trove-logo.png";
import "./styles.css";

type Theme = "light" | "dark";
const THEME_STORAGE_KEY = "deepsense-theme";

/**
 * Light is the DeepSense default; an explicit stored choice always wins, and
 * the OS preference is the fallback. The pre-paint script in index.html has
 * already stamped data-theme on <html> from the same key, so we seed state
 * from the DOM to stay in agreement with what the user already sees.
 */
function initialTheme(): Theme {
  const fromDom = document.documentElement.getAttribute("data-theme");
  if (fromDom === "light" || fromDom === "dark") return fromDom;
  const stored = localStorage.getItem(THEME_STORAGE_KEY);
  if (stored === "light" || stored === "dark") return stored;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(initialTheme);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  }, [theme]);

  /* The attribute is stamped here as well as in the effect above, and the order
     matters: reasoningStyles' palette() resolves token values by reading the
     computed style of <html> DURING render, and an effect runs only after the
     render it would have informed. Setting it in the handler means the
     re-render this triggers already sees the incoming theme; nothing re-renders
     those components a second time, so the effect alone would leave every
     inline-coloured chip, confidence readout and stream rail on the outgoing
     plane's hues. The effect still owns persistence and the initial sync. */
  const toggle = () => {
    const next: Theme = theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    setTheme(next);
  };

  return [theme, toggle];
}

/**
 * Light / dark switch. The icon shows the destination, not the current state:
 * a moon means "go dark", a sun means "go light".
 */
function ThemeToggle({ theme, onToggle }: { theme: Theme; onToggle: () => void }) {
  const next = theme === "dark" ? "light" : "dark";
  return (
    <button
      type="button"
      className="theme-toggle"
      onClick={onToggle}
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
    >
      {theme === "light" ? (
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
          <path
            d="M13.2 9.6A5.2 5.2 0 0 1 6.4 2.8a.5.5 0 0 0-.7-.6A6 6 0 1 0 13.8 10.3a.5.5 0 0 0-.6-.7Z"
            fill="currentColor"
          />
        </svg>
      ) : (
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
          <circle cx="8" cy="8" r="3.1" fill="currentColor" />
          <g stroke="currentColor" strokeWidth="1.3" strokeLinecap="round">
            <path d="M8 1v2M8 13v2M1 8h2M13 8h2M3 3l1.4 1.4M11.6 11.6L13 13M13 3l-1.4 1.4M4.4 11.6L3 13" />
          </g>
        </svg>
      )}
    </button>
  );
}

function App() {
  const location = useLocation();
  const [theme, toggleTheme] = useTheme();
  const reasoningActive = location.pathname.startsWith("/reasoning");
  const fleetActive = location.pathname.startsWith("/fleet");

  return (
    <div className="app">
      <header className="app-header">
        <div className="app-header-inner">
          <Link to="/reasoning" className="brand-lockup" aria-label="DeepSense — Cyber">
            <img src={markBareReversed} alt="" className="brand-mark" />
            <span className="brand-wordmark">
              Deep<b>Sense</b>
            </span>
            <span className="brand-product">Cyber</span>
          </Link>
          <div className="header-actions">
            <nav className="app-nav" aria-label="Primary">
              <Link to="/reasoning" className={reasoningActive ? "active" : ""} aria-current={reasoningActive ? "page" : undefined}>
                Reasoning
              </Link>
              <Link to="/fleet" className={fleetActive ? "active" : ""} aria-current={fleetActive ? "page" : undefined}>
                Fleet
              </Link>
            </nav>
            <ThemeToggle theme={theme} onToggle={toggleTheme} />
          </div>
        </div>
      </header>

      <main className="app-main">
        <Routes>
          <Route path="/" element={<Navigate to="/reasoning" replace />} />
          <Route
            path="/reasoning"
            element={
              <div className="dashboard">
                <Reasoning />
              </div>
            }
          />
          <Route
            path="/fleet"
            element={
              <div className="dashboard">
                <Fleet />
              </div>
            }
          />
          <Route path="*" element={<Navigate to="/reasoning" replace />} />
        </Routes>
      </main>

      <footer className="app-footer">
        <img src={troveLogo} alt="Trove" className="app-footer-logo" />
        <p className="app-footer-tagline">Intelligently protecting our future</p>
      </footer>
    </div>
  );
}

export default App;

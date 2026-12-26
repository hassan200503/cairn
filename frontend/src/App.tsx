import { useEffect, useState } from "react";
import { usePolicy } from "./hooks";
import { Icon } from "./icons";
import { NAV_GROUPS, PAGE_LABELS, isPageId, type PageId } from "./nav";
import { AboutPage } from "./pages/About";
import { AdminPage } from "./pages/Admin";
import { AdvisorPage } from "./pages/Advisor";
import { ApprovalsPage } from "./pages/Approvals";
import { ArtifactsPage } from "./pages/Artifacts";
import { AvbPage, CatalogPage, RollbackPage, VabPage } from "./pages/Checks";
import { DevicePage } from "./pages/Device";
import { DevicesPage } from "./pages/Devices";
import { DoctorPage } from "./pages/Doctor";
import { ExecutePage } from "./pages/Execute";
import { FlashPage } from "./pages/Flash";
import { JobsPage } from "./pages/Jobs";
import { OverviewPage } from "./pages/Overview";
import { RecoveryPage } from "./pages/Recovery";
import { SamsungPage } from "./pages/Samsung";
import { WizardPage } from "./pages/Wizard";

function readHash(): PageId {
  const value = window.location.hash.replace(/^#\/?/, "");
  return isPageId(value) ? value : "overview";
}

function renderPage(page: PageId, navigate: (page: PageId) => void) {
  switch (page) {
    case "overview":
      return <OverviewPage navigate={navigate} />;
    case "flash":
      return <FlashPage />;
    case "doctor":
      return <DoctorPage />;
    case "device":
      return <DevicePage />;
    case "wizard":
      return <WizardPage />;
    case "artifacts":
      return <ArtifactsPage />;
    case "devices":
      return <DevicesPage />;
    case "approvals":
      return <ApprovalsPage />;
    case "samsung":
      return <SamsungPage />;
    case "advisor":
      return <AdvisorPage />;
    case "admin":
      return <AdminPage />;
    case "about":
      return <AboutPage />;
    case "avb":
      return <AvbPage />;
    case "rollback":
      return <RollbackPage />;
    case "vab":
      return <VabPage />;
    case "catalog":
      return <CatalogPage />;
    case "recovery":
      return <RecoveryPage />;
    case "jobs":
      return <JobsPage />;
    case "execute":
      return <ExecutePage />;
  }
}

export default function App() {
  const [page, setPage] = useState<PageId>(() => readHash());
  const [menuOpen, setMenuOpen] = useState(false);
  const { policy } = usePolicy();
  const realEnabled = policy?.enabled === true;

  useEffect(() => {
    function onHashChange() {
      setPage(readHash());
      setMenuOpen(false);
    }
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  function navigate(next: PageId) {
    if (next === page) {
      setMenuOpen(false);
      return;
    }
    window.location.hash = next;
    setPage(next);
    setMenuOpen(false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  return (
    <div className="app">
      <aside className={`sidebar${menuOpen ? " open" : ""}`}>
        <div className="brand">
          <span className="brand-mark">
            <svg viewBox="0 0 40 40" aria-hidden="true">
              <path d="M20 5 31 23a3 3 0 0 1-2.6 4.6H11.6A3 3 0 0 1 9 23z" fill="currentColor" />
              <path d="M20 16 25 25a2 2 0 0 1-1.7 2.8h-6.6A2 2 0 0 1 15 25z" fill="#070a12" opacity="0.72" />
              <rect x="8" y="30" width="24" height="3" rx="1.5" fill="currentColor" opacity="0.55" />
            </svg>
          </span>
          <span className="brand-text">
            <strong>CAIRN</strong>
            <span>workbench</span>
          </span>
          <button
            type="button"
            className="icon-btn sidebar-close"
            onClick={() => setMenuOpen(false)}
            aria-label="Close navigation"
          >
            <Icon name="close" size={18} />
          </button>
        </div>

        <nav className="side-nav" aria-label="Main navigation">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <div className="nav-label">{group.label}</div>
              {group.items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-item${page === item.id ? " active" : ""}`}
                  aria-current={page === item.id ? "page" : undefined}
                  onClick={() => navigate(item.id)}
                >
                  <Icon name={item.icon} size={17} />
                  <span>{item.label}</span>
                  {item.id === "execute" && <span className="nav-tag">SIM</span>}
                </button>
              ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-foot">
          <div className="foot-card">
            <div className="foot-row">
              <span className="status-dot" />
              <strong>Local workbench</strong>
            </div>
            <p>Loopback only. No telemetry. Requires no cloud; the AI advisor is optional and advisory.</p>
            <div className="foot-chips">
              <span>ADR-027</span>
              <span>ADR-031</span>
            </div>
          </div>
        </div>
      </aside>

      {menuOpen && (
        <button
          type="button"
          className="sidebar-overlay"
          aria-label="Close navigation"
          onClick={() => setMenuOpen(false)}
        />
      )}

      <div className="main">
        <header className="topbar">
          <button
            type="button"
            className="icon-btn menu-btn"
            onClick={() => setMenuOpen(true)}
            aria-label="Open navigation"
          >
            <Icon name="menu" size={19} />
          </button>
          <div className="breadcrumb">
            <span>Workbench</span>
            <Icon name="chevron" size={13} />
            <strong>{PAGE_LABELS[page]}</strong>
          </div>
          <div className="topbar-right">
            <span className="top-chip">
              <span className="status-dot" />
              Loopback
            </span>
            <span className={`top-chip${realEnabled ? " top-chip-warn" : ""}`}>
              <Icon name="lock" size={13} />
              {realEnabled ? "Real enabled (operator risk)" : "Simulator-only"}
            </span>
          </div>
        </header>

        <main className="content">{renderPage(page, navigate)}</main>
      </div>
    </div>
  );
}

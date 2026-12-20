import React, { Suspense, lazy, useEffect, useState } from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import NavBar from './components/NavBar';
import PageErrorBoundary from './components/PageErrorBoundary';
import './styles.css';

// The globe and the OSINT directory are large, so they load only when opened.
const GlobalThreatMap = lazy(() => import('./pages/GlobalThreatMap'));
const OsintToolkit = lazy(() => import('./pages/OsintToolkit'));

export const PAGES = [
  { path: '/', code: '01', label: 'Dashboard', component: App },
  { path: '/global', code: '02', label: 'Global Threat Map', component: GlobalThreatMap },
  { path: '/osint', code: '03', label: 'OSINT Toolkit', component: OsintToolkit }
];

function Root() {
  const [path, setPath] = useState(window.location.pathname);

  useEffect(() => {
    const onPop = () => setPath(window.location.pathname);
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = (to) => {
    if (to === path) return;
    window.history.pushState({}, '', to);
    setPath(to);
    window.scrollTo(0, 0);
  };

  const page = PAGES.find((p) => p.path === path) || PAGES[0];
  const Page = page.component;
  useEffect(() => { document.title = `${page.label} — CyberGuard AI`; }, [page]);

  return (
    <>
      <NavBar pages={PAGES} current={page.path} navigate={navigate} />
      <PageErrorBoundary resetKey={page.path}>
        <Suspense fallback={<p className="loading-text page-loading">Loading module<span className="blink">_</span></p>}>
          <Page />
        </Suspense>
      </PageErrorBoundary>
    </>
  );
}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>
);

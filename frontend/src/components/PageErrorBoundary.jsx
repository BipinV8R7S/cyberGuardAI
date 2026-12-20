import { Component } from 'react';

const RELOAD_KEY = 'cg_reloaded_for_update';

// After a deploy, an old tab asks for code files that no longer exist.
const isStaleBundle = (err) => /dynamically imported module|Importing a module script failed|Failed to fetch|error loading dynamically|ChunkLoadError|MIME type/i
  .test(String(err?.message || err));

/** Keeps one broken page from blanking the whole site, and recovers from stale code after an update. */
export default class PageErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidCatch(error) {
    console.error('Page error:', error);
    if (isStaleBundle(error)) {
      let already = false;
      try { already = sessionStorage.getItem(RELOAD_KEY) === '1'; sessionStorage.setItem(RELOAD_KEY, '1'); } catch { /* ignore */ }
      if (!already) window.location.reload();
    }
  }

  componentDidUpdate(prev) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) {
      try { sessionStorage.removeItem(RELOAD_KEY); } catch { /* ignore */ }
      return this.props.children;
    }
    const stale = isStaleBundle(this.state.error);
    return (
      <div className="app-shell">
        <div className="alert-banner" role="alert">
          {stale
            ? 'CyberGuard AI was just updated. Reload the page to get the new version.'
            : `This page hit an error (${String(this.state.error.message || this.state.error).slice(0, 140)}). The rest of the site still works.`}
          <button type="button" className="hud-btn" style={{ marginLeft: 12 }} onClick={() => window.location.reload()}>Reload</button>
        </div>
      </div>
    );
  }
}

export default function NavBar({ pages, current, navigate }) {
  return (
    <nav className="page-nav" aria-label="Pages">
      {pages.map((p) => (
        <a
          key={p.path}
          href={p.path}
          className={`page-tab ${p.path === current ? 'active' : ''}`}
          aria-current={p.path === current ? 'page' : undefined}
          onClick={(e) => {
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
            e.preventDefault();
            navigate(p.path);
          }}
        >
          <span className="page-tab-code">{p.code}</span>
          {p.label}
        </a>
      ))}
    </nav>
  );
}

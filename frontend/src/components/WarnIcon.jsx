export default function WarnIcon({ size = 18 }) {
  return (
    <svg className="warn-icon" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">
      <path d="M12 2.5 22.5 21h-21L12 2.5Z" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
      <path d="M12 9v5.5" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" />
      <circle cx="12" cy="17.6" r="1.3" fill="currentColor" />
    </svg>
  );
}

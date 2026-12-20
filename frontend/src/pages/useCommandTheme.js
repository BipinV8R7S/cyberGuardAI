import { useEffect } from 'react';

/** Switches the page background to the deep-blue command theme while mounted. */
export default function useCommandTheme() {
  useEffect(() => {
    document.body.dataset.theme = 'command';
    return () => { delete document.body.dataset.theme; };
  }, []);
}

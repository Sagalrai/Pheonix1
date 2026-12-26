import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import './globals.css';

export const metadata = {
  title: 'Phoenix',
  description: 'Find security problems in your local apps and fix them safely.',
};

export default function Layout({ children }) {
  return <html lang="en"><body>{children}</body></html>;
}

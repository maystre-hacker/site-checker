import './globals.css';
export const metadata = { title: 'Site Checker', description: 'Check uptime, SSL certificates, security headers and broken links.' };
export const viewport = { width: 'device-width', initialScale: 1 };
export default function Layout({ children }) {
  return <html lang="en"><body>{children}</body></html>;
}

import { createRoot } from 'react-dom/client';
import { App } from './App';
import './theme/tokens.css';
import './shell.css';
import './features/cockpit/cockpit-sidebar.css';
import './features/cockpit/cockpit-main.css';

const rootElement = document.getElementById('root');

if (!rootElement) {
  throw new Error('GHOSTRECON React UI: elemento #root ausente');
}

createRoot(rootElement).render(<App />);

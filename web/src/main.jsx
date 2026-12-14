import React from 'react';
import { createRoot } from 'react-dom/client';
import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/600.css';
import './index.css';
import App from './App.jsx';
import { translate } from './i18n.js';
import { watermark } from './watermark.js';

watermark();

createRoot(document.getElementById('root')).render(<><App /><footer className="p-4 text-center text-sm text-muted">watchers id revan</footer></>);
translate();

export default {
  content: ['./web/index.html', './web/src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: { canvas: '#0b1117', panel: '#121a24', line: '#2a3847', ink: '#e8eef5', muted: '#a3b3c4', accent: '#2dd4bf' },
      fontFamily: { sans: ['"IBM Plex Sans"', 'system-ui', 'sans-serif'] },
    },
  },
};

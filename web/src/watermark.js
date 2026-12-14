const TEXT = 'watchers id revan';
const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="280" height="180"><text x="140" y="90" text-anchor="middle" transform="rotate(-28 140 90)" font-family="sans-serif" font-size="18" fill="#8fa3b8" fill-opacity=".17">${TEXT}</text></svg>`;
const CSS = Object.entries({ position: 'fixed', inset: '0', display: 'block', visibility: 'visible', opacity: '1', transform: 'none', filter: 'none', 'clip-path': 'none', mask: 'none', width: 'auto', height: 'auto', 'content-visibility': 'visible', 'pointer-events': 'none', 'z-index': '2147483647', 'background-image': `url("data:image/svg+xml,${encodeURIComponent(svg)}")`, 'print-color-adjust': 'exact' })
  .map(([k, v]) => `${k}:${v} !important`).join(';');

export function watermark() {
  let node, expected;
  const paint = () => {
    if (node?.parentNode === document.documentElement && node.getAttribute('style') === expected && node.attributes.length === 2) return;
    node?.remove();
    node = document.createElement('wm-' + Math.random().toString(36).slice(2, 8));
    node.setAttribute('aria-hidden', 'true');
    node.setAttribute('style', CSS);
    expected = node.getAttribute('style');
    document.documentElement.appendChild(node);
  };
  paint();
  new MutationObserver(paint).observe(document.documentElement, { childList: true, subtree: true, attributes: true });
  setInterval(paint, 1000);
}

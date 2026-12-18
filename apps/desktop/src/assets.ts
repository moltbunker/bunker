export const origin = "bunker-app://desktop";
export const brandAsset = "assets/moltbot_head-2110a461d916.png";
export const entryURL = `${origin}/index.html`;
// The same page, opened as the small window under the menu bar icon.
export const menuURL = `${entryURL}?menu`;

// No URL-to-filesystem mapping beyond the packaged renderer and hashed Vite assets.
export function assetPath(url: string): string | undefined {
  if (url === entryURL || url === menuURL) return "index.html";
  if (!url.startsWith(`${origin}/`)) return;
  const path = url.slice(origin.length + 1);
  if (path === brandAsset) return path;
  if (/^assets\/[a-zA-Z0-9_-]+\.(?:css|js)$/.test(path)) return path;
  // The redrawn head of the first screens, under the name the build gives it.
  if (/^assets\/moltbot-[a-zA-Z0-9_-]{8}\.svg$/.test(path)) return path;
}

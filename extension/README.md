# PortalGuard MV3 Browser Extension (Skeleton)

This folder contains a **least-privilege Manifest V3** browser extension connecting to the local PortalGuard backend (`http://127.0.0.1:4100`).

## Permissions Used (Minimal)
- `activeTab` — inspects the current tab only when you click the PortalGuard toolbar icon.
- `scripting` — runs the metadata-only form descriptor script inside the active tab after click.
- `sidePanel` — renders the PortalGuard side panel UI.
- `storage` — reserved for user preferences (history remains OFF by default).

**Intentionally omitted:** `<all_urls>`, `cookies`, `history`, `webRequest`, `clipboardRead`, and any input `.value` access.

## Loading in Chrome / Edge
1. Start the backend API from the project root: `npm run dev:backend`
2. Open `chrome://extensions` (or `edge://extensions`).
3. Enable **Developer mode**.
4. Click **Load unpacked** and select this `extension/` folder.

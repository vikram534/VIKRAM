BriefReady with cross-browser accounts
======================================

Run it (needs Node.js 18 or newer, no installs):
    node server.js
Then open http://localhost:3000 in ANY browser. Accounts, drafts and history
are stored on the server in the ./data folder, so the same login works in
Chrome, Firefox, Edge and on other devices.

To use it from other devices, run server.js on a machine they can reach and
put it behind HTTPS (a host or reverse proxy such as Caddy or nginx).
Password hashing in the browser needs HTTPS or localhost.

Options:  PORT=8080 DATA_DIR=/path/to/data node server.js

Without the server (double-clicking index.html) the app works exactly as
before, using this browser's own storage only.

Existing accounts made earlier in a browser are uploaded to the server the
first time that user signs in while the server is running.
Back up the data folder to keep accounts. Do not share it: it holds
password hashes and users' briefs.

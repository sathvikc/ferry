# Ferry

Share files and folders with every device on your local network, from the browser, with no install on the other devices and no dependencies on the server.

## Run

```
npm start
```

It prints the addresses to open on other devices, for example `https://192.168.1.102:8080`, and the certificate's SHA-256 fingerprint. Needs Node 20.15 or newer.

- `PORT=9000 npm start` changes the port.
- `UPLOAD_DIR=/path npm start` changes where files are stored (default `./uploads`).
- `FERRY_HOME=/path npm start` changes where the certificate lives (default `~/.ferry/tls`).

## HTTPS

Ferry serves https on its port, so nothing on the network between two devices (a proxy, a logger, shared Wi-Fi) can read files, names or users, or change what is sent. Typing `http://` on the same port redirects to `https://`.

On first start it makes its own certificate, covering `localhost`, this machine's name and every LAN address, and keeps it, so the fingerprint stays the same across restarts. It is rebuilt only near expiry or when the machine gets a new LAN address (old addresses are kept, so moving between networks does not flip it back and forth).

Because the certificate is self-made, each browser warns once. Before you accept, compare the fingerprint the browser shows with the one ferry printed:

- **Chrome:** "Your connection is not private" → Advanced → Proceed. Chrome remembers this for a while and asks again later. To see the fingerprint, click "Not secure" in the address bar → certificate details.
- **iPhone Safari:** "This Connection Is Not Private" → Show Details → visit this website → Visit Website. View Certificate in that screen shows the SHA-256 fingerprint.

If the fingerprints differ, something in between is intercepting: do not continue. To stop the warnings for good on your own devices, you can install `~/.ferry/tls/cert.pem` as a trusted certificate.

The certificate is written in DER by `cert.js` and signed with `node:crypto`. That avoids depending on an `openssl` binary, which Windows usually lacks, and keeps ferry at zero dependencies.

## What it does

- Upload files or whole folders by drag and drop, paste, or the Files and Folder buttons; each upload shows its own progress bar.
- Every open page updates live over Server-Sent Events: new files, deletes, renames and who is online.
- Each browser gets a random name (editable) and files are grouped by who shared them.
- Folders download as one zip, streamed from the stored files with an exact size, so the browser shows real progress; files over 4 GB are supported (ZIP64).
- One click deletes a file or folder for everyone.

## Files

- `server.js`: HTTP routes, upload streaming, metadata in `uploads/meta.json`, live events.
- `zip.js`: streaming ZIP writer (stored entries, ZIP64 when needed).
- `cert.js`: makes and keeps the self-signed certificate.
- `test/https.test.js`: a real ferry, a second client and a recording relay; run with `npm test`.
- `public/index.html`: the whole UI, vanilla JS and CSS.

## Security

Traffic is encrypted, but there is no access control by design: anyone on the same network who opens the page can download or delete anything. Run it on networks you trust, not public Wi-Fi.

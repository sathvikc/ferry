# Ferry

Share files and folders with every device on your local network, from the browser, with no install on the other devices and no dependencies on the server.

## Run

```
npm start
```

It prints the addresses to open on other devices, for example `http://192.168.1.102:8080`. Needs Node 20.15 or newer.

- `PORT=9000 npm start` changes the port.
- `UPLOAD_DIR=/path npm start` changes where files are stored (default `./uploads`).
- `FERRY_HOME=/path` changes where this machine's peer key and known peers live (default `~/.ferry`).

## Encrypted link between two machines

Run ferry on both machines and point one at the other. Each browser then only talks to the ferry on its own machine, and the two ferries talk to each other encrypted, so anything on the network between them (a proxy, a logger, a shared Wi-Fi) sees only ciphertext: no file contents, no file or folder names, no user names.

On machine A (where the files live):

```
node server.js
```

On machine B:

```
node server.js --peer 192.168.1.5:8080
```

then open `http://localhost:8080` on B. It shows and does everything the normal page does, including folder zips.

The first time B connects, both terminals print the same short code, like `46D7-2063`. Check that they match and type `yes` on B. If they differ, something in between is intercepting, and B sends nothing. After that B remembers A's key and connects without asking; if A's key ever changes, B refuses until you remove the old entry from `~/.ferry/peers.json`.

### Optional password

```
node server.js --password 'something long'                           # on A
node server.js --peer 192.168.1.5:8080 --password 'something long'   # on B
```

With a password set on A, its plain page only answers A itself. Other machines get in only through `--peer` with the same password, so other people on the network can no longer browse or delete files. `FERRY_PASSWORD` works too and keeps the password out of your shell history.

### What it protects and what it does not

- Protected: everything between the two ferries, against watching and against tampering (a changed byte makes the transfer fail instead of arriving altered). Recorded traffic cannot be replayed.
- Not protected: the files on A's disk, which are stored as they are today. Devices that open A's IP in a browser directly, without running ferry, still use plain http.
- Crypto: X25519 key exchange (long-term key per machine in `~/.ferry`, fresh keys per session), HKDF, AES-256-GCM in framed streams, scrypt for the password. All from `node:crypto`, still zero dependencies.

## What it does

- Upload files or whole folders by drag and drop, paste, or the Files and Folder buttons; each upload shows its own progress bar.
- Every open page updates live over Server-Sent Events: new files, deletes, renames and who is online.
- Each browser gets a random name (editable) and files are grouped by who shared them.
- Folders download as one zip, streamed from the stored files with an exact size, so the browser shows real progress; files over 4 GB are supported (ZIP64).
- One click deletes a file or folder for everyone.

## Files

- `server.js`: HTTP routes, upload streaming, metadata in `uploads/meta.json`, live events.
- `zip.js`: streaming ZIP writer (stored entries, ZIP64 when needed).
- `peer.js`: peer mode: handshake, code check, encrypted request and response streams.
- `test/peer.test.js`: two real ferries with a recording relay between them; run with `npm test`.
- `public/index.html`: the whole UI, vanilla JS and CSS.

## Security

Without a password there is none by design: anyone on the same network can download or delete anything. Run it on networks you trust, not public Wi-Fi, or use peer mode with a password.

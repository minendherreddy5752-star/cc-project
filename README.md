# Secure Image Steganography

This project now includes both:

- A console app: `stegapp.exe`
- A localhost web app with HTML UI: `http://localhost:8080`

The browser version follows the flow you shared:

1. Register or login with a hashed account password
2. Select a BMP image
3. Enter a secret message
4. Enter an encryption password
5. Convert that password into a DES key
6. Encrypt the message
7. Hide the encrypted bytes inside the image using LSB steganography
8. Save a new BMP file

For decryption:

1. Login
2. Load the BMP file
3. Enter the decryption password
4. Extract the hidden bytes
5. Regenerate the DES key from the password
6. Decrypt and display the message

## What This Version Supports

- Local username/password registration
- Salted SHA-256 password hashing for account storage
- DES encryption in CBC mode with a per-message IV
- LSB steganography inside uncompressed 24-bit BMP images
- Extraction and integrity checking during decryption
- Localhost HTML interface with register, login, encrypt, decrypt, and download flow

## Files

- `main.c`: menu and app flow
- `webcli.c`: command-line backend used by the localhost server
- `auth.c` / `auth.h`: registration and login
- `crypto.c` / `crypto.h`: hashing, DES key generation, encryption, decryption
- `stego.c` / `stego.h`: BMP steganography
- `util.c` / `util.h`: file and console helpers
- `server.js`: local HTTP server for the browser UI
- `public/`: HTML, CSS, and JavaScript for the browser UI
- `build.ps1`: build script for MinGW GCC on Windows
- `run-localhost.ps1`: build and start the local web app

## Build

From PowerShell in this folder:

```powershell
.\build.ps1
```

This produces `stegapp.exe` and `webcli.exe`.

## Run The Browser UI

```powershell
.\run-localhost.ps1
```

Then open:

```text
http://localhost:8080
```

## Run The Console App

```powershell
.\stegapp.exe
```

## Important Note

This project uses DES because that is the algorithm in your requested flow. DES is considered outdated for real-world security, so this is best treated as an educational or academic implementation.

## BMP Requirement

Use an uncompressed 24-bit BMP image. PNG, JPG, and compressed BMP files are not supported by this version.
